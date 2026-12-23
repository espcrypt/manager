package app

import (
	"errors"
	"os"
	"sync"
	"time"

	"espcrypt/internal/accounts"
	"espcrypt/internal/front"
	"espcrypt/internal/pwdb"
	"espcrypt/internal/pwimport"
)

type (
	AccountView   = accounts.View
	ImportPreview = accounts.ImportPreview
	ImportSummary = accounts.ImportSummary
)

var passwordState struct {
	sync.Mutex
	db      *pwdb.DB
	device  string
	rev     uint32
	pending *pwimport.Result
}

func (a *App) passwordDevice() (any, string, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, "", err
	}
	return d, d.Serial(), nil
}

func (a *App) loadPasswords() (*pwdb.DB, any, error) {
	d, serial, err := a.passwordDevice()
	if err != nil {
		return nil, nil, err
	}
	st := a.GetStatus()
	if passwordState.db != nil && passwordState.device == serial && st.Revision != 0 && passwordState.rev == st.Revision {
		return passwordState.db, d, nil
	}
	db, err := pwdb.Load(d)
	if err != nil {
		return nil, nil, err
	}
	passwordState.db, passwordState.device, passwordState.rev = db, serial, st.Revision
	return db, d, nil
}

func (a *App) savePasswords(db *pwdb.DB, d any) error {
	if err := pwdb.Save(d, db); err != nil {
		passwordState.db = nil
		return err
	}
	passwordState.db = nil
	return nil
}

func forgetPasswords() {
	passwordState.Lock()
	passwordState.db, passwordState.pending = nil, nil
	passwordState.Unlock()
}

func (a *App) ListAccounts() ([]AccountView, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return nil, err
	}
	return accounts.List(db, time.Now()), nil
}

func (a *App) GetAccount(id int) (pwdb.Account, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return pwdb.Account{}, err
	}
	acc, err := accounts.Get(db, id)
	if err != nil {
		return acc, err
	}
	if acc.URLs == nil {
		acc.URLs = []string{}
	}
	if acc.Fields == nil {
		acc.Fields = []pwdb.Field{}
	}
	return acc, nil
}

func (a *App) SaveAccount(acc pwdb.Account) (int, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, d, err := a.loadPasswords()
	if err != nil {
		return 0, err
	}
	if acc.ID, err = accounts.Put(db, acc); err != nil {
		return 0, err
	}
	if err := a.savePasswords(db, d); err != nil {
		return 0, err
	}
	a.logf("info", "Account %q saved on the espvault", acc.Title)
	return acc.ID, nil
}

func (a *App) DeleteAccount(id int) error {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, d, err := a.loadPasswords()
	if err != nil {
		return err
	}
	i := db.Find(id)
	if i < 0 {
		return errors.New("account not found")
	}
	title := db.Accounts[i].Title
	_ = db.Delete(id)
	if err := a.savePasswords(db, d); err != nil {
		return err
	}
	a.logf("info", "Account %q deleted", title)
	return nil
}

func (a *App) CopyAccountField(id int, field string) error {
	passwordState.Lock()
	db, _, err := a.loadPasswords()
	if err != nil {
		passwordState.Unlock()
		return err
	}
	acc, err := accounts.Get(db, id)
	passwordState.Unlock()
	if err != nil {
		return err
	}
	value, err := accounts.Field(acc, field)
	if err != nil {
		return err
	}
	if err := front.SetClipboard(value); err != nil {
		return err
	}
	go func() {
		time.Sleep(30 * time.Second)
		if current, err := front.Clipboard(); err == nil && current == value {
			_ = front.SetClipboard("")
		}
	}()
	return nil
}

func (a *App) SelectPasswordImportFile() (ImportPreview, error) {
	path, err := front.OpenFile(front.Files{Title: "Import passwords and codes"})
	if err != nil || path == "" {
		return ImportPreview{}, errors.New("cancelled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ImportPreview{}, err
	}
	defer wipeBytes(data)
	res, err := pwimport.Parse(data)
	if err != nil {
		return ImportPreview{}, err
	}
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return ImportPreview{}, err
	}
	passwordState.pending = res
	a.logf("info", "Read %d accounts (%s) from %s", len(res.Accounts), res.Format, path)
	return accounts.Preview(db, res), nil
}

func (a *App) CommitPasswordImport(indexes []int, passwords, codes bool) (ImportSummary, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	res := passwordState.pending
	if res == nil {
		return ImportSummary{}, errors.New("choose a file to import first")
	}
	db, d, err := a.loadPasswords()
	if err != nil {
		return ImportSummary{}, err
	}
	sum := accounts.Import(db, res, indexes, passwords, codes)
	if sum.Added+sum.Merged > 0 {
		if err := a.savePasswords(db, d); err != nil {
			return ImportSummary{}, err
		}
	}
	passwordState.pending = nil
	a.logf("info", "Imported %d accounts (%d added, %d merged, %d already there)", sum.Added+sum.Merged, sum.Added, sum.Merged, sum.Duplicate)
	return sum, nil
}

func (a *App) CancelPasswordImport() {
	passwordState.Lock()
	passwordState.pending = nil
	passwordState.Unlock()
}

func (a *App) GeneratePassword(length int) (string, error) {
	d, err := a.keyStore()
	if err != nil {
		return "", err
	}
	return accounts.Generate(d.NewKeyfileBytes, length)
}
