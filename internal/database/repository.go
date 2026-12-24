package database

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const querySelectProfile = "SELECT id, alias, host, user, COALESCE(password, ''), privateKey, COALESCE(startupCommand, ''), type, encrypted, ctime, mtime FROM SSH_Profile"

func scanProfile(row interface{ Scan(...any) error }) (SSHProfile, error) {
	var p SSHProfile
	if err := row.Scan(&p.Id, &p.Alias, &p.Host, &p.User, &p.Password, &p.PrivateKey, &p.StartupCommand, &p.AuthType, &p.Encrypted, &p.CTime, &p.MTime); err != nil {
		return SSHProfile{}, err
	}
	return p, nil
}

func (d *DB) CreateSSHProfile(profile SSHProfile) (int64, error) {
	res, err := d.db.Exec("INSERT INTO SSH_Profile (alias, host, user, password, privateKey, startupCommand, type, encrypted) VALUES(?, ?, ?, ?, ?, ?, ?, ?);", profile.Alias, profile.Host, profile.User, profile.Password, profile.PrivateKey, profile.StartupCommand, profile.AuthType, profile.Encrypted)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			err = fmt.Errorf("profile with alias '%s' already exists", profile.Alias)
		}
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) GetSSHProfileById(id int64) (SSHProfile, error) {
	return scanProfile(d.db.QueryRow(querySelectProfile+" WHERE id=?;", id))
}

func (d *DB) GetSSHProfileByAlias(alias string) (SSHProfile, error) {
	return scanProfile(d.db.QueryRow(querySelectProfile+" WHERE alias=?;", alias))
}

func (d *DB) GetAllSSHProfiles() ([]SSHProfile, error) {
	var profiles []SSHProfile

	rows, err := d.db.Query(querySelectProfile + ";")
	if err != nil {
		return profiles, err
	}
	defer rows.Close()

	for rows.Next() {
		profile, err := scanProfile(rows)
		if err != nil {
			return profiles, err
		}
		profiles = append(profiles, profile)
	}
	return profiles, rows.Err()
}

func (d *DB) UpdateSSHProfileById(id int64, updatedProfile SSHProfile) error {
	var auth string
	var query string

	if updatedProfile.AuthType == AuthTypePrivateKey {
		auth = string(updatedProfile.PrivateKey)
		query = "UPDATE SSH_Profile SET alias=?, host=?, user=?, privateKey=?, startupCommand=?, type=?, encrypted=?, mtime=? WHERE id=?;"
	} else {
		auth = updatedProfile.Password
		query = "UPDATE SSH_Profile SET alias=?, host=?, user=?, password=?, startupCommand=?, type=?, encrypted=?, mtime=? WHERE id=?;"
	}
	mtime := time.Now().Format("2006-01-02 15:04:05")

	if _, err := d.db.Exec(query, updatedProfile.Alias, updatedProfile.Host, updatedProfile.User, auth, updatedProfile.StartupCommand, updatedProfile.AuthType, updatedProfile.Encrypted, mtime, id); err != nil {
		return err
	}
	return nil
}

func (d *DB) DeleteSSHProfileById(id int64) error {
	var res sql.Result
	var err error

	if res, err = d.db.Exec("DELETE FROM SSH_Profile WHERE id=?", id); err != nil {
		return err
	}

	if updates, _ := res.RowsAffected(); updates == 0 {
		return fmt.Errorf("are you sure a profile with id '%d' exists?", id)
	}
	return nil
}
