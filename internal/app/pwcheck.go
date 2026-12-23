package app

import (
	"slices"
	"time"

	"espcrypt/internal/pwcheck"
	"espcrypt/internal/pwdb"
)

func (a *App) accountsForCheck() ([]pwdb.Account, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return nil, err
	}
	return slices.Clone(db.Accounts), nil
}

// CheckPasswords looks for weak, reused and old passwords on this computer.
func (a *App) CheckPasswords() (pwcheck.Report, error) {
	accounts, err := a.accountsForCheck()
	if err != nil {
		return pwcheck.Report{}, err
	}
	return pwcheck.Check(accounts, time.Now().Unix()), nil
}

// CheckLeakedPasswords compares the passwords with the public list of stolen
// ones. It only runs when the user asks for it.
func (a *App) CheckLeakedPasswords() ([]pwcheck.Leak, error) {
	accounts, err := a.accountsForCheck()
	if err != nil {
		return nil, err
	}
	leaks, err := pwcheck.Leaks(a.ctxOrBg(), pwcheck.RangeURL, accounts, func(done, total int) {
		a.emit("pwcheck:progress", map[string]int{"done": done, "total": total})
	})
	if err != nil {
		return nil, err
	}
	a.logf("info", "Compared the passwords with the public list of leaked ones")
	return leaks, nil
}
