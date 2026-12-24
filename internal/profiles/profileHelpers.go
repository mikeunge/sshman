package profiles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/logger"
	"github.com/mikeunge/sshman/pkg/ssh"
	"github.com/pterm/pterm"
)

// resolveProfile finds a profile by alias or id. The alias wins, older versions allowed numeric aliases.
func (s *ProfileService) resolveProfile(arg string) (database.SSHProfile, error) {
	profile, err := s.DB.GetSSHProfileByAlias(arg)
	if !errors.Is(err, sql.ErrNoRows) {
		return profile, err
	}
	if id, parseErr := strconv.ParseInt(arg, 10, 64); parseErr == nil {
		profile, err = s.DB.GetSSHProfileById(id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return profile, fmt.Errorf("no profile with alias or id '%s' found", arg)
	}
	return profile, err
}

// resolveProfiles finds all given profiles, a profile that is named twice is returned once.
func (s *ProfileService) resolveProfiles(args []string) ([]database.SSHProfile, error) {
	var profiles []database.SSHProfile
	seen := make(map[int64]bool)
	for _, arg := range args {
		profile, err := s.resolveProfile(arg)
		if err != nil {
			return nil, err
		}
		if !seen[profile.Id] {
			seen[profile.Id] = true
			profiles = append(profiles, profile)
		}
	}
	return profiles, nil
}

// dial connects to the server of a decrypted profile.
func (s *ProfileService) dial(profile *database.SSHProfile, sessionID string) (*ssh.SSHServer, error) {
	server := &ssh.SSHServer{
		User:           profile.User,
		Host:           profile.Host,
		ConfirmHostKey: confirmHostKey,
		Logger:         s.Logger,
		SessionID:      sessionID,
	}

	var err error
	if profile.AuthType == database.AuthTypePrivateKey {
		err = server.ConnectSSHServerWithPrivateKey(profile.PrivateKey)
	} else {
		err = server.ConnectSSHServerWithPassword(profile.Password)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	return server, nil
}

func (s *ProfileService) connect(profile *database.SSHProfile, sessionID string) error {
	server, err := s.dial(profile, sessionID)
	if err != nil {
		return err
	}
	defer server.Client.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	start := time.Now()
	if err := server.SpawnShell(ctx, profile.StartupCommand); err != nil {
		return err
	}
	end := time.Now()

	duration := end.Sub(start).Round(time.Second).String()
	s.Logger.LogWithDetails(logger.INFO, fmt.Sprintf("Session ended for %s@%s", profile.User, profile.Host), "connect", sessionID, duration, start, end, nil)
	pterm.Info.Printf("Session closed. (total: %s)\n", duration)
	return nil
}

// parseRemotePath splits "profile:path". Paths without a profile are local, as are those that
// start with "/", "./" or "../", so local files can have a colon in their name.
func parseRemotePath(path string) (profile, filePath string, isRemote bool) {
	for _, prefix := range []string{"/", "./", "../"} {
		if strings.HasPrefix(path, prefix) {
			return "", path, false
		}
	}
	profile, filePath, found := strings.Cut(path, ":")
	if !found || profile == "" || filePath == "" {
		return "", path, false
	}
	return profile, filePath, true
}
