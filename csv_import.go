package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	csvImportMaxFile = 128 << 10
	csvImportMaxBody = 512 << 10
	csvImportMaxRows = 100
)

type csvImportRow struct {
	Line     int
	Email    string
	Name     string
	Role     string
	GitHub   string `json:",omitempty"` // test identity login, "auto", or ""
	Password string `json:"-"`          // initial password for new people; never rendered
	Category string
	Problem  string
	Note     string `json:",omitempty"`
}

// HasPassword is for the preview, which never shows the password itself.
func (r csvImportRow) HasPassword() bool { return r.Password != "" }

type csvImportData struct {
	Cohort                             Cohort
	CSRF                               string
	Stage                              string
	Preview                            string
	New, Existing, Already, Problems   []csvImportRow
	Created, Added, Unchanged, Skipped int
	Activated                          int
	Messages                           []csvImportMessage
	FailedRows                         []csvImportRow
	ResultsURL                         string
	TestGitHubPrefix                   string
}

type csvImportMessage struct {
	ID            int64
	Email, Status string
}

type csvImportToken struct {
	Kind                               string
	Cohort                             int64
	Expires                            int64
	CSV                                string `json:"-"`          // sealed into SealedCSV when signed
	SealedCSV                          []byte `json:",omitempty"` // AES-GCM, so passwords never reach the page
	Created, Added, Unchanged, Skipped int
	Activated                          int            `json:",omitempty"`
	Outbox                             []int64        `json:",omitempty"`
	FailedRows                         []csvImportRow `json:",omitempty"`
}

// csvImportLimit must wrap authentication, since CSRF form parsing reads the body.
func (s *Server) csvImportLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > csvImportMaxBody {
			s.renderError(w, r, http.StatusRequestEntityTooLarge, "Import is too large.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, csvImportMaxBody)
		next(w, r)
	}
}

// csvAEAD encrypts the CSV carried in preview tokens; it may hold passwords.
func (s *Server) csvAEAD() cipher.AEAD {
	key := sha256.Sum256(append([]byte("keystone-csv-import-key\x00"), s.key.D.Bytes()...))
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func (s *Server) signCSVToken(sess Session, token csvImportToken) string {
	if token.CSV != "" {
		aead := s.csvAEAD()
		nonce := make([]byte, aead.NonceSize())
		_, _ = rand.Read(nonce)
		token.SealedCSV = aead.Seal(nonce, nonce, []byte(token.CSV), []byte(sess.CSRF))
	}
	data, _ := json.Marshal(token)
	payload := base64.RawURLEncoding.EncodeToString(data)
	mac := hmac.New(sha256.New, s.key.D.Bytes())
	mac.Write([]byte("keystone-csv-import\x00" + sess.CSRF + "\x00" + payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) readCSVToken(sess Session, raw, kind string, cohortID int64) (csvImportToken, error) {
	var token csvImportToken
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || len(raw) > csvImportMaxBody {
		return token, invalid("Invalid or expired import. Please preview the CSV again.")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	mac := hmac.New(sha256.New, s.key.D.Bytes())
	mac.Write([]byte("keystone-csv-import\x00" + sess.CSRF + "\x00" + parts[0]))
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return token, invalid("Invalid or expired import. Please preview the CSV again.")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(data, &token) != nil || token.Kind != kind || token.Cohort != cohortID || token.Expires <= s.store.now().Unix() {
		return csvImportToken{}, invalid("Invalid or expired import. Please preview the CSV again.")
	}
	if len(token.SealedCSV) > 0 {
		aead := s.csvAEAD()
		if len(token.SealedCSV) < aead.NonceSize() {
			return csvImportToken{}, invalid("Invalid or expired import. Please preview the CSV again.")
		}
		plain, err := aead.Open(nil, token.SealedCSV[:aead.NonceSize()], token.SealedCSV[aead.NonceSize():], []byte(sess.CSRF))
		if err != nil {
			return csvImportToken{}, invalid("Invalid or expired import. Please preview the CSV again.")
		}
		token.CSV, token.SealedCSV = string(plain), nil
	}
	return token, nil
}

// parseCSVImport reads email,name and optional role columns. With test
// GitHub identities on, optional github (a test identity or "auto") and
// password columns set up mock people.
func parseCSVImport(raw string, tg testGitHub) ([]csvImportRow, error) {
	if len(raw) > csvImportMaxFile || !utf8.ValidString(raw) {
		return nil, invalid("CSV must be valid UTF-8 and at most 128 KiB.")
	}
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(raw, "\ufeff")))
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		return nil, invalid("CSV must start with email,name and optional role columns.")
	}
	columns := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "email" && h != "name" && h != "role" && h != "github" && h != "password" {
			return nil, invalid("CSV columns must be email, name and optional role, github and password.")
		}
		if _, ok := columns[h]; ok {
			return nil, invalid("CSV columns must not be repeated.")
		}
		columns[h] = i
	}
	if _, ok := columns["email"]; !ok {
		return nil, invalid("CSV requires an email column.")
	}
	if _, ok := columns["name"]; !ok {
		return nil, invalid("CSV requires a name column.")
	}
	seen := map[string]bool{}
	seenGitHub := map[int64]bool{}
	var rows []csvImportRow
	for {
		fields, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, invalid("CSV contains malformed quoting.")
		}
		if len(rows) >= csvImportMaxRows {
			return nil, invalid("CSV may contain at most 100 rows.")
		}
		line, _ := reader.FieldPos(0)
		row := csvImportRow{Line: line, Role: RoleStudent}
		if len(fields) != len(header) {
			row.Problem = "Incorrect number of columns."
			rows = append(rows, row)
			continue
		}
		row.Email = strings.TrimSpace(fields[columns["email"]])
		row.Name = strings.TrimSpace(fields[columns["name"]])
		if idx, ok := columns["role"]; ok && strings.TrimSpace(fields[idx]) != "" {
			row.Role = strings.ToLower(strings.TrimSpace(fields[idx]))
		}
		if idx, ok := columns["github"]; ok {
			row.GitHub = strings.TrimSpace(fields[idx])
		}
		if idx, ok := columns["password"]; ok {
			row.Password = fields[idx]
		}
		email, emailErr := normalizeEmail(row.Email)
		if emailErr != nil {
			row.Problem = "Invalid email."
		} else {
			row.Email = email
			if seen[email] {
				row.Problem = "Duplicate email row."
			}
			seen[email] = true
		}
		if row.Problem == "" {
			if _, err := validName(row.Name); err != nil {
				row.Problem = "Invalid name."
			} else if validRole(row.Role) != nil {
				row.Problem = "Invalid role; use student, ta or instructor."
			} else {
				row.Problem = csvMockProblem(&row, tg, seenGitHub)
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, invalid("CSV contains no rows.")
	}
	return rows, nil
}

// csvMockProblem checks a row's github and password values, canonicalizing a
// chosen test identity. It returns the row's problem, or "".
func csvMockProblem(row *csvImportRow, tg testGitHub, seen map[int64]bool) string {
	if row.GitHub == "" && row.Password == "" {
		return ""
	}
	if !tg.enabled() {
		return "github and password columns need test GitHub identities (KEYSTONE_FAKE_GH=on)."
	}
	if strings.EqualFold(row.GitHub, "auto") {
		row.GitHub = "auto"
	} else if row.GitHub != "" {
		n, ok := tg.number(row.GitHub)
		if !ok {
			return fmt.Sprintf("%s is not a test identity (%s1, %s2, … or auto).", row.GitHub, tg.prefix, tg.prefix)
		}
		if seen[n] {
			return tg.login(n) + " is repeated in this file."
		}
		seen[n] = true
		row.GitHub = tg.login(n)
	}
	if row.Password != "" && len(row.Password) < minPasswordLength {
		return fmt.Sprintf("Password must be at least %d characters.", minPasswordLength)
	}
	return ""
}

func (s *Server) classifyCSVRows(cohortID int64, rows []csvImportRow) error {
	for i := range rows {
		row := &rows[i]
		if row.Problem != "" {
			row.Category = "Problems"
			continue
		}
		u, err := s.store.UserByEmail(row.Email)
		if errors.Is(err, ErrNotFound) {
			if n, ok := s.store.testGitHub.number(row.GitHub); ok {
				var taken bool
				if err := s.store.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE github_id = ?)`, -n).Scan(&taken); err != nil {
					return err
				}
				if taken {
					row.Category, row.Problem = "Problems", row.GitHub+" is already in use."
					continue
				}
			}
			row.Category = "New"
			continue
		}
		if err != nil {
			return err
		}
		if row.GitHub != "" || row.Password != "" {
			row.Note = "GitHub and password are ignored for existing people."
		}
		_, err = s.store.MemberRole(cohortID, u.ID)
		if errors.Is(err, ErrNotFound) {
			row.Category = "Existing"
		} else if err == nil {
			row.Category = "Already a member"
		} else {
			return err
		}
	}
	return nil
}

func (s *Server) csvCohort(w http.ResponseWriter, r *http.Request, u User) (Cohort, bool) {
	if !u.SuperAdmin {
		s.renderError(w, r, http.StatusForbidden, "Only super admins can edit rosters.")
		return Cohort{}, false
	}
	return s.cohortForAdmin(w, r, u)
}

func (s *Server) showCSV(w http.ResponseWriter, r *http.Request, status int, u User, sess Session, d csvImportData, msg string) {
	if isHTMX(r) && status >= 400 {
		s.htmxError(w, status, msg)
		return
	}
	d.CSRF = sess.CSRF
	d.TestGitHubPrefix = s.store.testGitHub.Prefix()
	p := newPage("Import CSV", u, sess, d)
	p.Error = msg
	if isHTMX(r) {
		s.execute(w, status, "csv_import.html", "csv-import", d)
	} else {
		s.render(w, status, "csv_import.html", p)
	}
}

func (s *Server) handleCSVImport(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.csvCohort(w, r, u)
	if ok {
		s.showCSV(w, r, http.StatusOK, u, sess, csvImportData{Cohort: c, Stage: "upload"}, "")
	}
}

func (s *Server) handleCSVPreview(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.csvCohort(w, r, u)
	if !ok {
		return
	}
	d := csvImportData{Cohort: c, Stage: "upload"}
	if s.cohortIsArchived(c.ID) {
		s.showCSV(w, r, http.StatusUnprocessableEntity, u, sess, d, "Archived cohorts are read-only.")
		return
	}
	var err error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		err = r.ParseMultipartForm(csvImportMaxBody)
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		s.showCSV(w, r, http.StatusUnprocessableEntity, u, sess, d, "Could not read the import form.")
		return
	}
	raw := r.PostFormValue("csv")
	if r.MultipartForm != nil && len(r.MultipartForm.File["file"]) > 1 {
		s.showCSV(w, r, 422, u, sess, d, "Choose either a file or pasted CSV.")
		return
	}
	if r.MultipartForm != nil && len(r.MultipartForm.File["file"]) == 1 && r.MultipartForm.File["file"][0].Filename != "" {
		files := r.MultipartForm.File["file"]
		if len(files) != 1 || strings.TrimSpace(raw) != "" {
			s.showCSV(w, r, 422, u, sess, d, "Choose either a file or pasted CSV.")
			return
		}
		file, openErr := files[0].Open()
		if openErr == nil {
			var b []byte
			b, openErr = io.ReadAll(io.LimitReader(file, csvImportMaxFile+1))
			file.Close()
			raw = string(b)
		}
		if openErr != nil {
			s.showCSV(w, r, 422, u, sess, d, "Could not read the CSV file.")
			return
		}
	}
	rows, err := parseCSVImport(raw, s.store.testGitHub)
	if err == nil {
		err = s.classifyCSVRows(c.ID, rows)
	}
	if err != nil {
		status, msg := userMessage(err)
		s.showCSV(w, r, status, u, sess, d, msg)
		return
	}
	d.Stage = "preview"
	for _, row := range rows {
		switch row.Category {
		case "New":
			d.New = append(d.New, row)
		case "Existing":
			d.Existing = append(d.Existing, row)
		case "Already a member":
			d.Already = append(d.Already, row)
		default:
			d.Problems = append(d.Problems, row)
		}
	}
	d.Preview = s.signCSVToken(sess, csvImportToken{Kind: "preview", Cohort: c.ID, Expires: s.store.now().Add(time.Hour).Unix(), CSV: raw})
	s.showCSV(w, r, 200, u, sess, d, "")
}

// Add an existing user without ever changing a membership created after preview.
func (s *Store) csvAddExisting(actor, cohortID int64, u User, role, cohortName string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO cohort_members (cohort_id, user_id, role) VALUES (?, ?, ?) ON CONFLICT (cohort_id, user_id) DO NOTHING`, cohortID, u.ID, role)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 0 {
		detail := u.Name + " <" + u.Email + "> added to " + cohortName + " as " + role
		if err := recordAuditWithDetailAt(tx, &actor, "cohort_member_added", "cohort_member", fmt.Sprintf("%d:%d", cohortID, u.ID), detail, s.now().Unix()); err != nil {
			return false, err
		}
	}
	return n != 0, tx.Commit()
}

func (s *Server) handleCSVConfirm(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.csvCohort(w, r, u)
	if !ok {
		return
	}
	d := csvImportData{Cohort: c, Stage: "upload"}
	if s.cohortIsArchived(c.ID) {
		s.showCSV(w, r, http.StatusUnprocessableEntity, u, sess, d, "Archived cohorts are read-only.")
		return
	}
	token, err := s.readCSVToken(sess, r.PostFormValue("preview"), "preview", c.ID)
	var rows []csvImportRow
	if err == nil {
		rows, err = parseCSVImport(token.CSV, s.store.testGitHub)
	}
	if err != nil {
		status, msg := userMessage(err)
		s.showCSV(w, r, status, u, sess, d, msg)
		return
	}
	result := csvImportToken{Kind: "results", Cohort: c.ID, Expires: s.store.now().Add(24 * time.Hour).Unix()}
	for _, row := range rows {
		if row.Problem != "" {
			result.Skipped++
			if len(result.FailedRows) < 10 {
				result.FailedRows = append(result.FailedRows, csvImportRow{Line: row.Line, Problem: row.Problem})
			}
			continue
		}
		member, lookupErr := s.store.UserByEmail(row.Email)
		if errors.Is(lookupErr, ErrNotFound) && (row.GitHub != "" || row.Password != "") {
			member, lookupErr = s.store.createMockMemberWithAudit(u.ID, row, c.ID, c.Name)
			if lookupErr == nil {
				if row.Password != "" {
					result.Activated++
				} else {
					result.Created++
					result.Outbox = append(result.Outbox, member.outboxID)
					s.dispatchOutbox(member.outboxID)
				}
				continue
			}
			var ve *ValidationError
			if errors.As(lookupErr, &ve) {
				result.Skipped++
				if len(result.FailedRows) < 10 {
					result.FailedRows = append(result.FailedRows, csvImportRow{Line: row.Line, Problem: ve.Msg})
				}
				continue
			}
		} else if errors.Is(lookupErr, ErrNotFound) {
			member, lookupErr = s.store.createInvitedMemberWithAudit(u.ID, row.Email, row.Name, c.ID, row.Role, c.Name)
			if lookupErr == nil {
				result.Created++
				result.Outbox = append(result.Outbox, member.outboxID)
				s.dispatchOutbox(member.outboxID)
				continue
			}
			if errors.Is(lookupErr, ErrConflict) {
				member, lookupErr = s.store.UserByEmail(row.Email)
			}
		}
		if lookupErr == nil {
			var added bool
			added, lookupErr = s.store.csvAddExisting(u.ID, c.ID, member, row.Role, c.Name)
			if lookupErr == nil {
				if added {
					result.Added++
				} else {
					result.Unchanged++
				}
				continue
			}
		}
		result.Skipped++
		row.Problem = "Could not import this row. Please retry."
		if len(result.FailedRows) < 10 {
			result.FailedRows = append(result.FailedRows, csvImportRow{Line: row.Line, Problem: row.Problem})
		}
	}
	target := fmt.Sprintf("/cohorts/%d/import/results?result=%s", c.ID, url.QueryEscape(s.signCSVToken(sess, result)))
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusOK)
	} else {
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

func (s *Server) handleCSVResults(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.csvCohort(w, r, u)
	if !ok {
		return
	}
	d := csvImportData{Cohort: c, Stage: "results", ResultsURL: r.URL.RequestURI()}
	token, err := s.readCSVToken(sess, r.URL.Query().Get("result"), "results", c.ID)
	if err != nil {
		status, msg := userMessage(err)
		s.showCSV(w, r, status, u, sess, d, msg)
		return
	}
	d.Created, d.Added, d.Unchanged, d.Skipped = token.Created, token.Added, token.Unchanged, token.Skipped
	d.Activated = token.Activated
	d.FailedRows = token.FailedRows
	for _, id := range token.Outbox {
		var m csvImportMessage
		err := s.store.db.QueryRow(`SELECT id, to_addr, status FROM email_outbox WHERE id = ?`, id).Scan(&m.ID, &m.Email, &m.Status)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			status, msg := userMessage(err)
			s.showCSV(w, r, status, u, sess, d, msg)
			return
		}
		d.Messages = append(d.Messages, m)
	}
	s.showCSV(w, r, 200, u, sess, d, "")
}
