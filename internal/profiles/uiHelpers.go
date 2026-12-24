package profiles

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/helpers"

	"atomicgo.dev/keyboard/keys"
	input_autocomplete "github.com/JoaoDanielRufino/go-input-autocomplete"
	"github.com/pterm/pterm"
)

type validator func(string) (string, error)

func parseAndVerifyInput(input *pterm.InteractiveTextInputPrinter, verify validator) (string, error) {
	t, err := input.Show()
	if err != nil {
		return t, err
	}
	return verify(t)
}

func (s *ProfileService) askSecret(label string) (string, error) {
	input := pterm.DefaultInteractiveTextInput.WithTextStyle(pterm.NewStyle(pterm.FgDefault)).WithDefaultText(label)
	if s.MaskInput {
		input.Mask = "*"
	}
	return input.Show()
}

// confirmKey asks to repeat the key, a typo would make the profile unreadable.
func (s *ProfileService) confirmKey(key string) error {
	repeated, err := s.askSecret("Repeat encryption key")
	if err != nil {
		return err
	}
	if repeated != key {
		return errors.New("encryption keys do not match")
	}
	return nil
}

// askKeyfile returns the content of the chosen keyfile, empty if no path was entered.
func askKeyfile() (string, error) {
	path, err := input_autocomplete.Read("Path to keyfile: ")
	if err != nil || path == "" {
		return "", err
	}
	data, err := helpers.ReadFile(helpers.SanitizePath(path))
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("keyfile %s is empty", path)
	}
	return string(data), nil
}

func confirmHostKey(host, fingerprint string) bool {
	pterm.Warning.Printf("The authenticity of host '%s' can't be established.\nKey fingerprint is %s\n", host, fingerprint)
	ok, err := pterm.DefaultInteractiveConfirm.WithDefaultText("Trust this host and add it to known_hosts?").Show()
	return err == nil && ok
}

func profileOption(p database.SSHProfile) string {
	return fmt.Sprintf("%d %s %s@%s (%s)", p.Id, p.Alias, p.User, p.Host, database.GetNameFromAuthType(p.AuthType))
}

func (s *ProfileService) loadOptions() ([]database.SSHProfile, []string, error) {
	profiles, err := s.DB.GetAllSSHProfiles()
	if err != nil {
		return nil, nil, err
	}
	if len(profiles) == 0 {
		return nil, nil, errors.New("no profiles found")
	}
	var options []string
	for _, p := range profiles {
		options = append(options, profileOption(p))
	}
	return profiles, options, nil
}

func (s *ProfileService) multiSelectProfiles(t string) ([]database.SSHProfile, error) {
	profiles, options, err := s.loadOptions()
	if err != nil {
		return nil, err
	}

	selected, err := pterm.DefaultInteractiveMultiselect.
		WithDefaultText(t).
		WithOptions(options).
		WithMaxHeight(len(options)).
		WithFilter(false).
		WithKeyConfirm(keys.Enter).
		WithKeySelect(keys.Space).
		WithCheckmark(&pterm.Checkmark{Checked: pterm.Green("+"), Unchecked: pterm.Red("-")}).
		Show()
	if err != nil {
		return nil, err
	}

	profiles = slices.DeleteFunc(profiles, func(p database.SSHProfile) bool {
		return !slices.Contains(selected, profileOption(p))
	})
	if len(profiles) == 0 {
		return nil, errors.New("no profiles selected, exiting")
	}
	return profiles, nil
}

func (s *ProfileService) selectProfile(t string) (database.SSHProfile, error) {
	profiles, options, err := s.loadOptions()
	if err != nil {
		return database.SSHProfile{}, err
	}

	selected, err := pterm.DefaultInteractiveSelect.
		WithDefaultText(t).
		WithOptions(options).
		WithMaxHeight(len(options)).
		WithFilter(false).
		Show()
	if err != nil {
		return database.SSHProfile{}, err
	}

	i := slices.Index(options, selected)
	if i < 0 {
		return database.SSHProfile{}, errors.New("no profile selected, exiting")
	}
	return profiles[i], nil
}

func prettyPrintProfiles(profiles []database.SSHProfile) error {
	var dFormat = "02.01.2006"

	data := [][]string{{"Id", "Alias", "User", "Host/IP", "Authentication", "Encrypted", "Created At"}} // define the table header
	for _, profile := range profiles {
		encrypted := "-"
		if profile.Encrypted {
			encrypted = "+"
		}
		data = append(data, []string{fmt.Sprintf("%d", profile.Id), profile.Alias, profile.User, profile.Host, database.GetNameFromAuthType(profile.AuthType), encrypted, profile.CTime.Format(dFormat)})
	}
	return pterm.DefaultTable.
		WithHasHeader().
		WithData(data).
		Render()
}

func validateUser(user string) (string, error) {
	if len(user) == 0 {
		return user, fmt.Errorf("user cannot be empty")
	} else if len(user) > 100 {
		return user, fmt.Errorf("your user is too big, 100 characters take it or leave it")
	}
	return user, nil
}

func validateHost(host string) (string, error) {
	_, _, err := helpers.SplitHostPort(host)
	return host, err
}

func validateAlias(alias string) (string, error) {
	if len(alias) == 0 {
		return alias, fmt.Errorf("alias cannot be empty")
	} else if len(alias) > 500 {
		return alias, fmt.Errorf("ok buddy, 500 characters is enough for an alias don't you think?")
	} else if _, err := strconv.ParseInt(alias, 10, 64); err == nil {
		return alias, fmt.Errorf("alias cannot be a number, it would be mixed up with profile ids")
	} else if strings.Contains(alias, ":") {
		return alias, fmt.Errorf("alias cannot contain ':', it separates profile and path in 'sshman cp'")
	}
	return alias, nil
}

func validatePassword(password string) (string, error) {
	if len(password) == 0 {
		return password, fmt.Errorf("password cannot be empty")
	}
	return password, nil
}
