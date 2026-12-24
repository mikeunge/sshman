package profiles

import (
	"fmt"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/helpers"
	"github.com/mikeunge/sshman/pkg/logger"

	"github.com/pterm/pterm"
)

// decryptProfile asks for the key until it fits or the retries are used up and returns the key.
func (s *ProfileService) decryptProfile(profile *database.SSHProfile, sessionID string) (string, error) {
	return decryptWith(profile, max(s.DecryptionRetries, 1), func() (string, error) {
		return s.askSecret(fmt.Sprintf("\nDecryption Key (%s)", profile.Alias))
	}, s.Logger, sessionID)
}

func decryptWith(profile *database.SSHProfile, maxTries int, askKey func() (string, error), log *logger.Logger, sessionID string) (string, error) {
	if !profile.Encrypted {
		return "", nil
	}

	for try := 1; ; try++ {
		key, err := askKey()
		if err != nil {
			return "", err
		}

		auth, err := helpers.DecryptString(authOf(profile), key)
		if err == nil {
			setAuth(profile, auth)
			profile.Encrypted = false
			log.Log(logger.INFO, fmt.Sprintf("Decrypted profile %s", profile.Alias), "decrypt", sessionID)
			return key, nil
		}

		log.LogError(fmt.Sprintf("Failed to decrypt profile %s, attempt %d/%d", profile.Alias, try, maxTries), "decrypt", sessionID, err)
		if try >= maxTries {
			return "", fmt.Errorf("could not decrypt profile '%s': %w", profile.Alias, err)
		}
		pterm.Warning.Println("Wrong password, please try again...")
	}
}

// authOf returns the password or the private key, depending on the auth type.
func authOf(profile *database.SSHProfile) string {
	if profile.AuthType == database.AuthTypePrivateKey {
		return string(profile.PrivateKey)
	}
	return profile.Password
}

func setAuth(profile *database.SSHProfile, auth string) {
	if profile.AuthType == database.AuthTypePrivateKey {
		profile.PrivateKey = []byte(auth)
	} else {
		profile.Password = auth
	}
}
