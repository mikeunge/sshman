package scp

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/bramvdbogaerde/go-scp"
	"github.com/mikeunge/sshman/pkg/ssh"
)

type SCPCopier struct {
	SSHServer *ssh.SSHServer
}

func NewSCPCopier(server *ssh.SSHServer) *SCPCopier {
	return &SCPCopier{
		SSHServer: server,
	}
}

// CopyToRemote uploads a local file to a remote server using true SCP protocol
func (s *SCPCopier) CopyToRemote(localPath, remotePath string) error {
	file, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("failed to open local file: %v", err)
	}
	defer file.Close()

	// Get the file info to determine permissions
	fileInfo, err := file.Stat()
	if err != nil {
		return fmt.Errorf("failed to get file info: %v", err)
	}
	if !fileInfo.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", localPath)
	}

	client, err := scp.NewClientBySSH(s.SSHServer.Client)
	if err != nil {
		return fmt.Errorf("failed to create SCP client: %v", err)
	}
	defer client.Close()

	// Convert file mode to octal string format required by SCP (e.g., "0644")
	permStr := fmt.Sprintf("%04o", fileInfo.Mode().Perm())
	if err := client.CopyFile(context.Background(), file, remotePath, permStr); err != nil {
		return fmt.Errorf("failed to upload file via SCP: %v", err)
	}
	return nil
}

// CopyFromRemote downloads a remote file to local using true SCP protocol
func (s *SCPCopier) CopyFromRemote(remotePath, localPath string) error {
	client, err := scp.NewClientBySSH(s.SSHServer.Client)
	if err != nil {
		return fmt.Errorf("failed to create SCP client: %v", err)
	}
	defer client.Close()

	if info, err := os.Stat(localPath); err == nil && info.IsDir() {
		localPath = filepath.Join(localPath, path.Base(remotePath))
	}
	return replaceFile(localPath, func(file *os.File) error {
		if err := client.CopyFromRemote(context.Background(), file, remotePath); err != nil {
			return fmt.Errorf("failed to download file via SCP: %v", err)
		}
		return nil
	})
}

// replaceFile writes to a temporary file next to path and only replaces path if write succeeds.
func replaceFile(path string, write func(*os.File) error) error {
	// write through symlinks instead of replacing them
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	info, statErr := os.Stat(path)
	if statErr == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}

	tmpPath := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666)
	if err != nil {
		return fmt.Errorf("failed to create local file: %v", err)
	}
	defer os.Remove(tmpPath) // no-op after the rename
	defer file.Close()

	if statErr == nil {
		if err := file.Chmod(info.Mode().Perm()); err != nil {
			return err
		}
	}
	if err := write(file); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
