package profiles

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/helpers"
	"github.com/mikeunge/sshman/pkg/logger"
	"github.com/mikeunge/sshman/pkg/scp"

	"github.com/pterm/pterm"
)

type ProfileService struct {
	DB                *database.DB
	MaskInput         bool
	DecryptionRetries int
	Logger            *logger.Logger
}

// logResult writes the outcome of a command to the log and passes the error on.
func (s *ProfileService) logResult(command, sessionID string, start time.Time, err error) error {
	if err != nil {
		s.Logger.LogError("Command failed", command, sessionID, err)
		return err
	}
	end := time.Now()
	s.Logger.LogWithDetails(logger.INFO, "Command finished", command, sessionID, end.Sub(start).String(), start, end, nil)
	return nil
}

func (s *ProfileService) NewProfile(skipEncryption bool) error {
	start := time.Now()
	sessionID := fmt.Sprintf("new_profile_%d", start.Unix())
	return s.logResult("new", sessionID, start, s.newProfile(skipEncryption))
}

func (s *ProfileService) newProfile(skipEncryption bool) error {
	var encKey string
	profile := database.SSHProfile{Encrypted: !skipEncryption}

	bold := pterm.DefaultBasicText.WithStyle(pterm.NewStyle(pterm.Bold))
	bold.Println("Creating new ssh profile")
	writer := pterm.DefaultInteractiveTextInput.WithTextStyle(pterm.NewStyle(pterm.FgDefault))

	var err error
	if !skipEncryption {
		if encKey, err = s.askSecret("Encryption key"); err != nil {
			return err
		}
		if encKey == "" {
			return errors.New("encryption key cannot be empty, use --no-encrypt to store the profile unencrypted")
		}
		if err = s.confirmKey(encKey); err != nil {
			return err
		}
	}

	if profile.User, err = parseAndVerifyInput(writer.WithDefaultText("User"), validateUser); err != nil {
		return err
	}
	if profile.Host, err = parseAndVerifyInput(writer.WithDefaultText("Host (host or host:port)"), validateHost); err != nil {
		return err
	}
	if profile.Alias, err = parseAndVerifyInput(writer.WithDefaultText("Alias"), validateAlias); err != nil {
		return err
	}

	authTypeOptions := []string{"Password", "Private Key"}
	selectedOption, err := pterm.DefaultInteractiveSelect.WithDefaultText("What kind of authentication do you need?").WithOptions(authTypeOptions).Show()
	if err != nil {
		return err
	}
	if profile.AuthType, err = database.GetAuthTypeFromName(selectedOption); err != nil {
		return err
	}

	var auth string
	if profile.AuthType == database.AuthTypePassword {
		if auth, err = s.askSecret("Password"); err != nil {
			return err
		}
		if _, err = validatePassword(auth); err != nil {
			return err
		}
	} else {
		if auth, err = askKeyfile(); err != nil {
			return err
		}
		if auth == "" {
			return errors.New("path to keyfile cannot be empty")
		}
	}
	if !skipEncryption {
		if auth, err = helpers.EncryptString(auth, encKey); err != nil {
			return err
		}
	}
	setAuth(&profile, auth)

	if profile.StartupCommand, err = writer.WithDefaultText("Startup Command (optional, press Enter to skip)").Show(); err != nil {
		return err
	}

	if create, _ := pterm.DefaultInteractiveConfirm.WithDefaultText("\nCreate new profile?").Show(); !create {
		fmt.Println()
		pterm.Info.Println("Profile creation aborted, exiting.")
		return nil
	}

	id, err := s.DB.CreateSSHProfile(profile)
	if err != nil {
		return err
	}

	fmt.Println()
	pterm.Info.Printf("Successfully created profile: ID %d - %s\n", id, profile.Alias)
	return nil
}

// UpdateProfile updates the profile with the given alias or id, without one the user selects it.
func (s *ProfileService) UpdateProfile(arg string) error {
	start := time.Now()
	sessionID := fmt.Sprintf("update_%d", start.Unix())
	return s.logResult("update", sessionID, start, s.updateProfile(arg, sessionID))
}

func (s *ProfileService) updateProfile(arg, sessionID string) error {
	original, err := s.getProfile(arg, "Select profile you want to update")
	if err != nil {
		return err
	}

	bold := pterm.DefaultBasicText.WithStyle(pterm.NewStyle(pterm.Bold))
	bold.Printf("Updating: %d %s\n", original.Id, original.Alias)
	decrypted := original
	encKey, err := s.decryptProfile(&decrypted, sessionID)
	if err != nil {
		return err
	}

	// updated keeps the stored (encrypted) credentials unless new ones are entered
	updated := original
	writer := pterm.DefaultInteractiveTextInput.WithTextStyle(pterm.NewStyle(pterm.FgDefault))
	fmt.Println()
	if updated.User, err = parseAndVerifyInput(writer.WithDefaultText("User").WithDefaultValue(original.User), validateUser); err != nil {
		return err
	}
	if updated.Host, err = parseAndVerifyInput(writer.WithDefaultText("Host (host or host:port)").WithDefaultValue(original.Host), validateHost); err != nil {
		return err
	}
	if updated.Alias, err = writer.WithDefaultText("Alias").WithDefaultValue(original.Alias).Show(); err != nil {
		return err
	}
	// an unchanged alias is always fine, older versions had weaker rules
	if updated.Alias != original.Alias {
		if _, err = validateAlias(updated.Alias); err != nil {
			return err
		}
	}

	var auth string
	if original.AuthType == database.AuthTypePassword {
		bold.Println("Press enter to keep the original password.")
		auth, err = s.askSecret("Password")
	} else {
		bold.Println("Press enter to keep the original keyfile.")
		auth, err = askKeyfile()
	}
	if err != nil {
		return err
	}
	if auth != "" {
		if original.Encrypted {
			bold.Println("Press enter to keep the original encryption key.")
			newKey, err := s.askSecret("(New) Encryption key")
			if err != nil {
				return err
			}
			if newKey != "" {
				if err := s.confirmKey(newKey); err != nil {
					return err
				}
				encKey = newKey
			}
			if auth, err = helpers.EncryptString(auth, encKey); err != nil {
				return err
			}
		}
		setAuth(&updated, auth)
	}

	if updated.StartupCommand, err = writer.WithDefaultText("Startup Command").WithDefaultValue(original.StartupCommand).Show(); err != nil {
		return err
	}

	if reflect.DeepEqual(original, updated) {
		fmt.Println()
		pterm.Info.Println("Nothing was updated, exiting.")
		return nil
	}

	if update, _ := pterm.DefaultInteractiveConfirm.WithDefaultText("\nDo you want to update the profile?").Show(); !update {
		fmt.Println()
		pterm.Info.Println("Profile update aborted, exiting.")
		return nil
	}

	if err := s.DB.UpdateSSHProfileById(original.Id, updated); err != nil {
		return err
	}

	fmt.Println()
	pterm.Info.Println("Successfully updated profile")
	return nil
}

// DeleteProfiles deletes the given profiles, without any the user selects them.
func (s *ProfileService) DeleteProfiles(args []string) error {
	profiles, err := s.getProfiles(args, "Select profiles to delete")
	if err != nil {
		return err
	}

	fmt.Println()
	for _, profile := range profiles {
		fmt.Println(profileOption(profile))
	}
	if d, _ := pterm.DefaultInteractiveConfirm.WithDefaultText(fmt.Sprintf("\nDelete %d profile(s)?", len(profiles))).Show(); !d {
		fmt.Println()
		pterm.Info.Println("Profile deletion aborted, exiting.")
		return nil
	}

	for _, profile := range profiles {
		if err := s.DB.DeleteSSHProfileById(profile.Id); err != nil {
			return fmt.Errorf("could not delete profile '%s': %w", profile.Alias, err)
		}
	}

	fmt.Println()
	pterm.Info.Printf("Successfully deleted %d profile(s).\n", len(profiles))
	return nil
}

// ConnectToServer opens a shell, without an alias or id the user selects the profile.
func (s *ProfileService) ConnectToServer(arg string) error {
	start := time.Now()
	sessionID := fmt.Sprintf("connect_%d", start.Unix())

	profile, err := s.getProfile(arg, "Select profile to connect to")
	if err != nil {
		return s.logResult("connect", sessionID, start, err)
	}
	s.Logger.Log(logger.INFO, fmt.Sprintf("Connecting to profile: %s (%s@%s)", profile.Alias, profile.User, profile.Host), "connect", sessionID)
	if _, err = s.decryptProfile(&profile, sessionID); err == nil {
		err = s.connect(&profile, sessionID)
	}
	return s.logResult("connect", sessionID, start, err)
}

func (s *ProfileService) ImportProfiles(path string) error {
	data, err := helpers.ReadFile(helpers.SanitizePath(path))
	if err != nil {
		return err
	}
	profiles, err := parseProfilesCSV(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("could not import %s: %w", path, err)
	}

	var failed []error
	for _, profile := range profiles {
		if _, err := s.DB.CreateSSHProfile(profile); err != nil {
			failed = append(failed, err)
		}
	}
	pterm.Info.Printf("Imported %d of %d profile(s).\n", len(profiles)-len(failed), len(profiles))
	return errors.Join(failed...)
}

// ExportProfiles writes the given profiles to a CSV file, without any the user selects them.
func (s *ProfileService) ExportProfiles(args []string, decrypt bool, path string) error {
	start := time.Now()
	sessionID := fmt.Sprintf("export_%d", start.Unix())
	return s.logResult("export", sessionID, start, s.exportProfiles(args, decrypt, path, sessionID))
}

func (s *ProfileService) exportProfiles(args []string, decrypt bool, path, sessionID string) error {
	profiles, err := s.getProfiles(args, "Select profiles to export")
	if err != nil {
		return err
	}
	if decrypt {
		for i := range profiles {
			if _, err := s.decryptProfile(&profiles[i], sessionID); err != nil {
				return err
			}
		}
	}

	if path == "" {
		path = fmt.Sprintf("%d.csv", time.Now().Unix())
	}
	if err := exportProfilesToCSV(helpers.SanitizePath(path), profiles); err != nil {
		return fmt.Errorf("could not export to csv, %w", err)
	}
	pterm.Success.Printf("Export created: %s\n", path)
	return nil
}

func (s *ProfileService) ProfilesList() error {
	profiles, err := s.DB.GetAllSSHProfiles()
	if err != nil {
		return err
	}
	if len(profiles) == 0 {
		return errors.New("no profiles found")
	}
	return prettyPrintProfiles(profiles)
}

// CopyFile copies a file from or to a server, the remote side has the format "profile:path".
func (s *ProfileService) CopyFile(from, to string) error {
	start := time.Now()
	sessionID := fmt.Sprintf("scp_%d", start.Unix())
	return s.logResult("cp", sessionID, start, s.copyFile(from, to, sessionID))
}

func (s *ProfileService) copyFile(from, to, sessionID string) error {
	fromProfile, fromPath, download := parseRemotePath(from)
	toProfile, toPath, upload := parseRemotePath(to)
	if download == upload {
		return errors.New("exactly one of source and destination must reference a profile (format: profile:path)")
	}

	profile, err := s.resolveProfile(fromProfile + toProfile) // one of them is empty
	if err != nil {
		return err
	}
	if _, err = s.decryptProfile(&profile, sessionID); err != nil {
		return err
	}
	server, err := s.dial(&profile, sessionID)
	if err != nil {
		return err
	}
	defer server.Client.Close()

	copier := scp.NewSCPCopier(server)
	if upload {
		if strings.HasSuffix(toPath, "/") {
			toPath += filepath.Base(fromPath)
		}
		pterm.Info.Printf("Uploading %s to %s:%s\n", fromPath, profile.Alias, toPath)
		err = copier.CopyToRemote(fromPath, toPath)
	} else {
		pterm.Info.Printf("Downloading %s:%s to %s\n", profile.Alias, fromPath, toPath)
		err = copier.CopyFromRemote(fromPath, toPath)
	}
	if err != nil {
		return err
	}
	pterm.Success.Println("File transfer completed successfully!")
	return nil
}

func (s *ProfileService) getProfile(arg, prompt string) (database.SSHProfile, error) {
	if arg == "" {
		return s.selectProfile(prompt)
	}
	return s.resolveProfile(arg)
}

func (s *ProfileService) getProfiles(args []string, prompt string) ([]database.SSHProfile, error) {
	if len(args) == 0 {
		return s.multiSelectProfiles(prompt)
	}
	return s.resolveProfiles(args)
}
