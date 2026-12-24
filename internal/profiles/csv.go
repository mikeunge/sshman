package profiles

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/helpers"
)

var csvHeader = []string{"Id", "Alias", "User", "Host/IP", "Auth Type", "Authentication", "Encrypted", "Created At", "Startup Command"}

// exportProfilesToCSV writes a new file, it holds credentials so only the owner may read it.
func exportProfilesToCSV(path string, profiles []database.SSHProfile) error {
	data := [][]string{csvHeader}
	for _, profile := range profiles {
		encrypted := "-"
		if profile.Encrypted {
			encrypted = "+"
		}
		data = append(data, []string{fmt.Sprintf("%d", profile.Id), profile.Alias, profile.User, profile.Host, database.GetNameFromAuthType(profile.AuthType), authOf(&profile), encrypted, profile.CTime.Format("02.01.2006"), profile.StartupCommand})
	}

	// O_EXCL: never overwrite a file, it could also have wider permissions
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return errors.Join(csv.NewWriter(file).WriteAll(data), file.Close())
}

func parseProfilesCSV(r io.Reader) ([]database.SSHProfile, error) {
	records, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return nil, err
	}

	var profiles []database.SSHProfile
	for i, d := range records {
		if i == 0 {
			continue
		}
		if len(d) < 8 {
			return nil, fmt.Errorf("line %d: expected at least 8 columns, got %d", i+1, len(d))
		}

		authType, err := database.GetAuthTypeFromName(d[4])
		if err != nil {
			return nil, err
		}
		profile := database.SSHProfile{
			Alias:    d[1],
			User:     d[2],
			Host:     d[3],
			AuthType: authType,
			// decrypted exports of older versions are marked as encrypted too
			Encrypted: d[6] == "+" && helpers.IsEncrypted(d[5]),
		}
		setAuth(&profile, d[5])
		if len(d) > 8 { // missing in exports before v2.0.0
			profile.StartupCommand = d[8]
		}
		profiles = append(profiles, profile)
	}
	return profiles, nil
}
