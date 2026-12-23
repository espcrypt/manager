package main

// The logins on a board: names, passwords, 2FA codes and notes.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"espcrypt/internal/accounts"
	"espcrypt/internal/pwcheck"
	"espcrypt/internal/pwdb"
	"espcrypt/internal/pwimport"
	"espcrypt/internal/slots"
)

const passwordsUsage = `usage: espcrypt passwords <command>

  passwords [list] [search]        the logins on your espvault, with their 2FA codes
  passwords show <name>            everything but the secrets; --secrets shows those too
  passwords copy <name> [password|username|email|code]
  passwords add <name>             asks for the password
      --username <u> --email <e> --url <a,b> --folder <f> --notes <text>
      --generate [--length 24]     a password made by the board instead
      --no-password --code         a login without a password; also ask for a 2FA key or otpauth link
      --field <name=value>         a field of your own; "name=" takes it away
  passwords edit <name>            the same flags, and --name, --new-password, --remove-code
  passwords delete <name>
  passwords import <file>          what is in an export of another password manager or 2FA app
      <name>...|--all              put those on the board; --no-passwords, --no-codes
  passwords check                  weak, reused and old passwords
      --leaked                     also compare with the public list of stolen passwords; only the
                                   first 5 of 40 characters of a hash leave this computer
  passwords generate [length]      a new password; --copy puts it on the clipboard`

func passwordsCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list show copy add edit delete import check generate")
	f, err := parseFlags(rest, "username email url folder notes length field name",
		"secrets generate no-password code new-password remove-code all no-passwords no-codes leaked copy")
	if err != nil {
		return err
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	if cmd == "generate" {
		return generateCmd(b, f)
	}
	if !b.st.PasswordStore {
		return fmt.Errorf("firmware %s keeps no logins yet (espcrypt update)", b.st.Version)
	}
	db, err := pwdb.Load(b.dev)
	if err != nil {
		return err
	}
	name := strings.Join(f.args, " ")
	switch cmd {
	case "", "list":
		return listAccounts(db, name)
	case "check":
		return checkAccounts(db, f.has("leaked"))
	case "import":
		return importAccounts(b, db, f)
	case "add":
		if strings.TrimSpace(name) == "" {
			return errors.New(passwordsUsage)
		}
		acc := pwdb.Account{Title: name}
		if err := fillAccount(b, &acc, f); err != nil {
			return err
		}
		return saveAccount(b, db, acc)
	}
	field := ""
	if n := len(f.args); cmd == "copy" && n > 1 && slices.Contains([]string{"password", "username", "email", "code"}, strings.ToLower(f.args[n-1])) {
		field, name = strings.ToLower(f.args[n-1]), strings.Join(f.args[:n-1], " ")
	}
	acc, err := findNamed(db.Accounts, name, "login", func(a pwdb.Account) string { return a.Title }, func(a pwdb.Account) int { return a.ID })
	if err != nil {
		return err
	}
	switch cmd {
	case "show":
		showAccount(acc, f.has("secrets"))
	case "copy":
		if field == "" {
			if field = "password"; acc.Password == "" && acc.TOTP != nil {
				field = "code"
			}
		}
		value, err := accounts.Field(acc, field)
		if err != nil {
			return err
		}
		return copyOut(value, acc.Title+": "+field)
	case "edit":
		if len(f.val) == 0 {
			return errors.New("say what to change (espcrypt passwords help)")
		}
		if err := fillAccount(b, &acc, f); err != nil {
			return err
		}
		return saveAccount(b, db, acc)
	case "delete":
		msg := acc.Title + " is erased from " + b.label() + "."
		if acc.TOTP != nil {
			msg += " Make sure you can still sign in to this account another way."
		}
		if err := sureOn(b, msg); err != nil {
			return err
		}
		if err := db.Delete(acc.ID); err != nil {
			return err
		}
		if err := pwdb.Save(b.dev, db); err != nil {
			return err
		}
		fmt.Println(acc.Title, "deleted")
	}
	return nil
}

func saveAccount(b *board, db *pwdb.DB, acc pwdb.Account) error {
	if _, err := accounts.Put(db, acc); err != nil {
		return err
	}
	if err := pwdb.Save(b.dev, db); err != nil {
		return err
	}
	fmt.Println(acc.Title, "saved")
	return nil
}

func listAccounts(db *pwdb.DB, search string) error {
	var rows []string
	search = strings.ToLower(search)
	for _, v := range accounts.List(db, time.Now()) {
		if text := strings.Join(append([]string{v.Title, v.Username, v.Email, v.Folder}, v.URLs...), " "); !strings.Contains(strings.ToLower(text), search) {
			continue
		}
		rows = append(rows, fmt.Sprintf("%d\t%s\t%s\t%s\t%s\t%s", v.ID, v.Title, or(or(v.Username, v.Email), "-"),
			map[bool]string{true: "yes", false: "-"}[v.HasPassword], codeText(v), or(v.Folder, "-")))
	}
	if len(rows) == 0 {
		if search != "" {
			return errors.New("no login has that in it")
		}
		fmt.Println("No logins yet (espcrypt passwords add <name>, or import <file>).")
		return nil
	}
	return table("ID\tNAME\tUSER\tPASSWORD\t2FA CODE\tFOLDER", rows)
}

func codeText(v accounts.View) string {
	if !v.HasTOTP {
		return "-"
	}
	return fmt.Sprintf("%s (%d s)", v.Code, v.Remaining)
}

func showAccount(acc pwdb.Account, secrets bool) {
	fmt.Println(accountText(acc, secrets))
}

func accountText(acc pwdb.Account, secrets bool) string {
	var lines []string
	add := func(name, value string) {
		if value != "" {
			lines = append(lines, fmt.Sprintf("%-10s %s", name, value))
		}
	}
	hide := func(s string) string {
		if s == "" || secrets {
			return s
		}
		return fmt.Sprintf("(%d characters)", len([]rune(s)))
	}
	add("Name", acc.Title)
	add("Username", acc.Username)
	add("Email", acc.Email)
	add("Password", hide(acc.Password))
	if acc.TOTP != nil {
		code, left := accounts.Code(acc.TOTP, time.Now())
		add("2FA code", fmt.Sprintf("%s (%d s)", code, left))
		if secrets {
			add("2FA key", acc.TOTP.Secret)
		}
	}
	add("Websites", strings.Join(acc.URLs, ", "))
	add("Folder", acc.Folder)
	for _, x := range acc.Fields {
		add(x.Name, hide(x.Value))
	}
	if acc.Updated > 0 {
		add("Changed", time.Unix(acc.Updated, 0).Format("2006-01-02"))
	}
	add("Notes", hide(acc.Notes))
	return strings.Join(lines, "\n")
}

// fillAccount changes what the flags say, and asks for the secrets.
func fillAccount(b *board, acc *pwdb.Account, f *flagSet) error {
	for name, to := range map[string]*string{"name": &acc.Title, "username": &acc.Username, "email": &acc.Email, "folder": &acc.Folder, "notes": &acc.Notes} {
		if f.has(name) {
			*to = f.val[name]
		}
	}
	if f.has("url") {
		acc.URLs = nil
		for _, u := range strings.Split(f.val["url"], ",") {
			if u = strings.TrimSpace(u); u != "" {
				acc.URLs = append(acc.URLs, u)
			}
		}
	}
	if f.has("field") {
		name, value, ok := strings.Cut(f.val["field"], "=")
		if !ok || strings.TrimSpace(name) == "" {
			return errors.New("--field is name=value")
		}
		acc.Fields = slices.DeleteFunc(slices.Clone(acc.Fields), func(x pwdb.Field) bool { return strings.EqualFold(x.Name, name) })
		if value != "" {
			acc.Fields = append(acc.Fields, pwdb.Field{Name: name, Value: value})
		}
	}
	var err error
	switch {
	case f.has("generate"):
		length, lerr := f.number("length", 24)
		if lerr != nil {
			return lerr
		}
		if acc.Password, err = newPassword(b, length); err != nil {
			return err
		}
	case f.has("no-password"):
		acc.Password = ""
	case f.has("new-password") || acc.ID == 0:
		if acc.Password, err = newSecret("Password: ", ""); err != nil {
			return err
		}
	}
	if f.has("remove-code") {
		acc.TOTP = nil
	}
	if f.has("code") {
		key, err := secret("2FA key (Base32) or otpauth link: ")
		if err != nil {
			return err
		}
		if acc.TOTP, err = parseCode(key); err != nil {
			return err
		}
	}
	return nil
}

func parseCode(key string) (*pwdb.TOTP, error) {
	t, _ := pwimport.ParseTOTP(strings.TrimSpace(key))
	if t != nil {
		if code, _ := accounts.Code(t, time.Now()); code == "" {
			t = nil
		}
	}
	if t == nil {
		return nil, errors.New("this is not a 2FA key: it has the letters A to Z and the digits 2 to 7, or starts with otpauth://")
	}
	return t, nil
}

func newPassword(b *board, length int) (string, error) {
	if length < 8 || length > 64 {
		return "", errors.New("a password has 8 to 64 characters")
	}
	return accounts.Generate(b.dev.NewKeyfileBytes, length)
}

func generateCmd(b *board, f *flagSet) error {
	length := 24
	if s := arg(f.args, 0); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return errors.New("the length is a number")
		}
		length = n
	}
	pw, err := newPassword(b, length)
	if err != nil {
		return err
	}
	if f.has("copy") {
		return copyOut(pw, "Password")
	}
	fmt.Println(pw)
	return nil
}

func importAccounts(b *board, db *pwdb.DB, f *flagSet) error {
	if len(f.args) == 0 {
		return errors.New("usage: espcrypt passwords import <file> [name ...|--all]")
	}
	data, err := os.ReadFile(cleanPath(f.args[0]))
	if err != nil {
		return err
	}
	res, err := pwimport.Parse(data)
	slots.Wipe(data)
	if err != nil {
		return err
	}
	p := accounts.Preview(db, res)
	for _, s := range p.Skipped {
		fmt.Fprintln(os.Stderr, "skipped", s)
	}
	var picked []int
	if f.has("all") {
		for _, r := range p.Rows {
			picked = append(picked, r.Index)
		}
	}
	for _, name := range f.args[1:] {
		found := false
		for _, r := range p.Rows {
			if strings.EqualFold(r.Title, name) {
				picked, found = append(picked, r.Index), true
			}
		}
		if !found {
			return fmt.Errorf("no login %q in this file", name)
		}
	}
	if len(picked) == 0 {
		var rows []string
		for _, r := range p.Rows {
			rows = append(rows, fmt.Sprintf("%s\t%s\t%s", r.Title, or(or(r.Username, r.Email), "-"), importNote(r)))
		}
		if err := table("NAME\tUSER\tON THE BOARD", rows); err != nil {
			return err
		}
		fmt.Printf("%d found (%s). Name the ones to add, or use --all.\n", len(p.Rows), p.Format)
		return nil
	}
	text, err := putAccounts(b, db, res, picked, !f.has("no-passwords"), !f.has("no-codes"))
	if err != nil {
		return err
	}
	fmt.Println(text)
	return nil
}

func importNote(r accounts.ImportRow) string {
	return map[string]string{"new": "new", "adds": "adds to a login that is there", "same": "is there already"}[r.Status]
}

// putAccounts imports and saves the picked accounts, and tells what it did.
func putAccounts(b *board, db *pwdb.DB, res *pwimport.Result, picked []int, passwords, codes bool) (string, error) {
	sum := accounts.Import(db, res, picked, passwords, codes)
	if sum.Added+sum.Merged > 0 {
		if err := pwdb.Save(b.dev, db); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%d added, %d completed, %d were there already; %d logins on the board", sum.Added, sum.Merged, sum.Duplicate, sum.Left), nil
}

// ---- password check ----

type checkRow struct {
	pwcheck.Row
	leaked int
	why    string
}

// passwordProblems is what is wrong, the worst first. With leaked it asks the
// public list of stolen passwords too.
func passwordProblems(ctx context.Context, db *pwdb.DB, leaked bool) (rows []checkRow, checked int, err error) {
	counts := map[int]int{}
	if leaked {
		list, err := pwcheck.Leaks(ctx, pwcheck.RangeURL, db.Accounts, func(done, total int) { report("Comparing with the list of leaked passwords", done, total) })
		endReport()
		if err != nil {
			return nil, 0, err
		}
		for _, l := range list {
			counts[l.ID] = l.Count
		}
	}
	r := pwcheck.Check(db.Accounts, time.Now().Unix())
	for _, row := range r.Rows {
		var why []string
		if n := counts[row.ID]; n > 0 {
			why = append(why, fmt.Sprintf("leaked: seen %d times in stolen lists", n))
		}
		if row.Weak != "" {
			why = append(why, "weak: "+row.Weak)
		}
		if len(row.Same) > 0 {
			why = append(why, "same password as "+strings.Join(row.Same, ", "))
		}
		if row.Old {
			why = append(why, "not changed since "+time.Unix(row.Updated, 0).Format("2006-01-02"))
		}
		if len(why) > 0 {
			rows = append(rows, checkRow{row, counts[row.ID], strings.Join(why, " · ")})
		}
	}
	worst := func(r checkRow) int {
		switch {
		case r.leaked > 0:
			return 0
		case r.Weak != "":
			return 1
		case len(r.Same) > 0:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(rows, func(x, y checkRow) int { return worst(x) - worst(y) })
	return rows, r.Checked, nil
}

func checkAccounts(db *pwdb.DB, leaked bool) error {
	found, checked, err := passwordProblems(context.Background(), db, leaked)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		fmt.Printf("%d passwords checked, nothing wrong with them\n", checked)
	} else {
		var rows []string
		for _, r := range found {
			rows = append(rows, fmt.Sprintf("%d\t%s\t%s\t%s", r.ID, r.Title, or(r.Username, "-"), r.why))
		}
		if err := table("ID\tNAME\tUSER\tWHAT IS WRONG", rows); err != nil {
			return err
		}
		fmt.Printf("%d of %d passwords need attention\n", len(found), checked)
	}
	if !leaked {
		fmt.Println("espcrypt passwords check --leaked also looks for stolen ones.")
	}
	return nil
}
