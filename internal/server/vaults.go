package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"espcrypt/internal/gocrypt"
)

const Vaults = "vaults"

type vaultConfig struct {
	Name    string `json:"name"`
	Created int64  `json:"created"`
}

type VaultInfo struct {
	ID         string `json:"id"`
	Server     string `json:"server"`
	ServerName string `json:"serverName"`
	Name       string `json:"name"`
	Created    int64  `json:"created"`
	Open       bool   `json:"open"`
	Place      string `json:"place"`
	Error      string `json:"error"`
}

type openVault struct {
	fs   *VaultFS
	name string
}

func vaultPlace(server, id string) string { return "vault:" + server + ":" + id }
func FilesPlace(server string) string     { return "files:" + server }

const LocalPlace = "local"

func (r Record) vaultPassword(id string) []byte {
	return []byte(hex.EncodeToString(r.Derive("vault", id)))
}

func (m *Manager) vaultInfo(r Record, id string, c vaultConfig) VaultInfo {
	place := vaultPlace(r.ID, id)
	m.mu.Lock()
	_, open := m.vaults[place]
	m.mu.Unlock()
	return VaultInfo{ID: id, Server: r.ID, ServerName: r.Name, Name: c.Name, Created: c.Created, Open: open, Place: place}
}

func (r Record) readVault(files *sftp.Client, id string) (vaultConfig, error) {
	var c vaultConfig
	data, err := readFile(files, r.Path(Vaults, id, "config.enc"), 1<<16)
	if err != nil {
		return c, err
	}
	plain, err := Open(r.Derive("config", id), Vaults+"|"+id, data)
	if err != nil {
		return c, errors.New("the settings of this vault do not open with the key on your espvault")
	}
	return c, json.Unmarshal(plain, &c)
}

func (m *Manager) Vaults(ctx context.Context, server string) ([]VaultInfo, error) {
	r, conn, err := m.Open(server)
	if err != nil {
		return nil, err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return nil, err
	}
	infos, err := files.ReadDirContext(ctx, r.Path(Vaults))
	if errors.Is(err, os.ErrNotExist) {
		return []VaultInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	index := []int{}
	for i, info := range infos {
		if info.IsDir() && idExpression.MatchString(info.Name()) {
			index = append(index, i)
		}
	}
	found := make([]*VaultInfo, len(infos))
	each(index, 8, func(i int) {
		id := infos[i].Name()
		c, err := r.readVault(files, id)
		v := m.vaultInfo(r, id, c)
		if err != nil {
			v.Name, v.Error = "Vault "+id, err.Error()
		}
		found[i] = &v
	})
	out := []VaultInfo{}
	for _, v := range found {
		if v != nil {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("give it a name")
	}
	if len(name) > 100 {
		return "", errors.New("this name is too long")
	}
	return name, nil
}

func (m *Manager) CreateVault(ctx context.Context, server, name string) (VaultInfo, error) {
	name, err := cleanName(name)
	if err != nil {
		return VaultInfo{}, err
	}
	list, err := m.Vaults(ctx, server)
	if err != nil {
		return VaultInfo{}, err
	}
	for _, v := range list {
		if strings.EqualFold(v.Name, name) {
			return VaultInfo{}, fmt.Errorf("there is already a vault called %s on this server", v.Name)
		}
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return VaultInfo{}, err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return VaultInfo{}, err
	}
	id := newID()
	password := r.vaultPassword(id)
	conf, err := gocrypt.Create(password)
	if err != nil {
		return VaultInfo{}, err
	}
	if _, err := gocrypt.Open(conf, password); err != nil {
		return VaultInfo{}, err
	}
	c := vaultConfig{Name: name, Created: time.Now().Unix()}
	sealed, err := SealConfig(r.Derive("config", id), Vaults, id, c)
	if err != nil {
		return VaultInfo{}, err
	}
	tmp := r.Path(".espcrypt", "tmp", randomToken(12))
	err = files.Mkdir(tmp)
	if err == nil {
		_ = files.Chmod(tmp, 0o700)
		err = makeCipherDir(files, path.Join(tmp, "data"))
	}
	if err == nil {
		err = writeFile(files, path.Join(tmp, "data", tempPrefix+"conf"), path.Join(tmp, "data", gocrypt.ConfigName), conf, 0o400)
	}
	if err == nil {
		err = writeFile(files, path.Join(tmp, "config.new"), path.Join(tmp, "config.enc"), sealed, 0o600)
	}
	if err == nil {
		err = files.Rename(tmp, r.Path(Vaults, id))
	}
	if err != nil {
		_, _ = conn.Helper(context.WithoutCancel(ctx), "rm", tmp)
		return VaultInfo{}, fmt.Errorf("the vault could not be made: %w", err)
	}
	m.logf("info", "[Server] The vault %s was made on %s", name, r.Name)
	if _, err := m.OpenVault(ctx, server, id); err != nil {
		return VaultInfo{}, err
	}
	return m.vaultInfo(r, id, c), nil
}

func (m *Manager) OpenVault(ctx context.Context, server, id string) (VaultInfo, error) {
	if !idExpression.MatchString(id) {
		return VaultInfo{}, errors.New("there is no such vault")
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return VaultInfo{}, err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return VaultInfo{}, err
	}
	c, err := r.readVault(files, id)
	if errors.Is(err, os.ErrNotExist) {
		return VaultInfo{}, errors.New("this vault is no longer on the server")
	}
	if err != nil {
		return VaultInfo{}, err
	}
	place := vaultPlace(r.ID, id)
	m.mu.Lock()
	have := m.vaults[place]
	m.mu.Unlock()
	if have == nil {
		root := r.Path(Vaults, id, "data")
		conf, err := readFile(files, path.Join(root, gocrypt.ConfigName), 1<<16)
		if err != nil {
			return VaultInfo{}, err
		}
		crypt, err := gocrypt.Open(conf, r.vaultPassword(id))
		if err != nil {
			return VaultInfo{}, err
		}
		m.mu.Lock()
		m.vaults[place] = &openVault{fs: newVaultFS(remote{conn: conn, folder: r.Folder}, root, crypt), name: c.Name}
		m.mu.Unlock()
		m.logf("info", "[Server] The vault %s on %s is open", c.Name, r.Name)
		m.changed()
	}
	return m.vaultInfo(r, id, c), nil
}

func (m *Manager) CloseVault(ctx context.Context, server, id string) error {
	r, err := m.record(server)
	if err != nil {
		return err
	}
	place := vaultPlace(r.ID, id)
	if m.busyWith(place) {
		return errors.New("files are still being copied; wait or cancel that first")
	}
	if err := m.closeWork(ctx, place); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.vaults, place)
	m.mu.Unlock()
	m.changed()
	return nil
}

func (m *Manager) RenameVault(ctx context.Context, server, id, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return err
	}
	c, err := r.readVault(files, id)
	if err != nil {
		return err
	}
	c.Name = name
	sealed, err := SealConfig(r.Derive("config", id), Vaults, id, c)
	if err != nil {
		return err
	}
	if err := writeFile(files, r.Path(".espcrypt", "tmp", randomToken(12)), r.Path(Vaults, id, "config.enc"), sealed, 0o600); err != nil {
		return err
	}
	m.changed()
	return nil
}

func (m *Manager) DeleteVault(ctx context.Context, server, id string) error {
	if !idExpression.MatchString(id) {
		return errors.New("there is no such vault")
	}
	if err := m.CloseVault(ctx, server, id); err != nil {
		return err
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return err
	}
	gone := r.Path(".espcrypt", "tmp", randomToken(12))
	if err := files.Rename(r.Path(Vaults, id), gone); err != nil {
		return err
	}
	m.logf("info", "[Server] A vault on %s was deleted", r.Name)
	m.changed()
	_, err = conn.Helper(ctx, "rm", gone)
	return err
}

type VaultKey struct {
	Folder   string `json:"folder"`
	Password string `json:"password"`
}

func (m *Manager) VaultKey(server, id string) (VaultKey, error) {
	if !idExpression.MatchString(id) {
		return VaultKey{}, errors.New("there is no such vault")
	}
	r, err := m.record(server)
	if err != nil {
		return VaultKey{}, err
	}
	return VaultKey{Folder: r.Path(Vaults, id, "data"), Password: string(r.vaultPassword(id))}, nil
}

func (m *Manager) Place(place string) (FS, error) {
	if place == LocalPlace {
		return LocalFS{}, nil
	}
	parts := strings.Split(place, ":")
	switch {
	case len(parts) == 2 && parts[0] == "files":
		return m.Files(parts[1])
	case len(parts) == 3 && parts[0] == "vault":
		_, conn, err := m.Open(parts[1])
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		v := m.vaults[place]
		if v == nil {
			return nil, errors.New("SERVER_VAULT_CLOSED: open this vault first")
		}
		if v.fs.conn != conn {
			next := newVaultFS(remote{conn: conn, folder: v.fs.folder}, v.fs.root, v.fs.crypt)
			v.fs = next
		}
		return v.fs, nil
	}
	return nil, errors.New("unknown place")
}

func placeServer(place string) string {
	if parts := strings.Split(place, ":"); len(parts) > 1 {
		return parts[1]
	}
	return ""
}
