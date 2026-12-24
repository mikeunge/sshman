package cli

import (
	"github.com/mikeunge/sshman/internal/profiles"

	"github.com/pterm/pterm"
	"github.com/pterm/pterm/putils"
	"github.com/spf13/cobra"
)

type App struct {
	Name        string
	Description string
	Version     string
	Author      string
	Github      string
	// Open returns the service and a function to release it. It only runs for commands that need it.
	Open func() (*profiles.ProfileService, func(), error)
}

// New builds the root command with all its subcommands.
func (app *App) New() *cobra.Command {
	root := &cobra.Command{
		Use:           app.Name,
		Short:         app.Description,
		Version:       app.Version,
		SilenceErrors: true, // main prints them
		SilenceUsage:  true,
	}
	root.SetVersionTemplate("v{{.Version}}\n")

	// run opens the service, calls fn and closes the service again
	run := func(fn func(s *profiles.ProfileService, args []string) error) func(*cobra.Command, []string) error {
		return func(_ *cobra.Command, args []string) error {
			service, release, err := app.Open()
			if err != nil {
				return err
			}
			defer release()
			return fn(service, args)
		}
	}

	list := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List all profiles",
		Args:    cobra.NoArgs,
		RunE:    run(func(s *profiles.ProfileService, _ []string) error { return s.ProfilesList() }),
	}

	connect := &cobra.Command{
		Use:   "connect [alias|id]",
		Short: "Connect to a server",
		Args:  cobra.MaximumNArgs(1),
		RunE:  run(func(s *profiles.ProfileService, args []string) error { return s.ConnectToServer(first(args)) }),
	}

	var noEncrypt bool
	newCmd := &cobra.Command{
		Use:   "new",
		Short: "Create a new profile",
		Args:  cobra.NoArgs,
		RunE:  run(func(s *profiles.ProfileService, _ []string) error { return s.NewProfile(noEncrypt) }),
	}
	newCmd.Flags().BoolVar(&noEncrypt, "no-encrypt", false, "don't encrypt the profile")

	update := &cobra.Command{
		Use:   "update [alias|id]",
		Short: "Update a profile",
		Args:  cobra.MaximumNArgs(1),
		RunE:  run(func(s *profiles.ProfileService, args []string) error { return s.UpdateProfile(first(args)) }),
	}

	deleteCmd := &cobra.Command{
		Use:     "delete [alias|id]...",
		Aliases: []string{"rm"},
		Short:   "Delete profiles",
		RunE:    run(func(s *profiles.ProfileService, args []string) error { return s.DeleteProfiles(args) }),
	}

	cp := &cobra.Command{
		Use:     "cp <source> <destination>",
		Short:   "Copy a file from or to a server",
		Long:    "Copy a file from or to a server.\n\nThe remote side has the format profile:path. Start a local path with ./ if its name has a colon.",
		Example: "  sshman cp ./app.log web:/tmp/\n  sshman cp web:/var/log/app.log .",
		Args:    cobra.ExactArgs(2),
		RunE:    run(func(s *profiles.ProfileService, args []string) error { return s.CopyFile(args[0], args[1]) }),
	}

	var decrypt bool
	var output string
	export := &cobra.Command{
		Use:   "export [alias|id]...",
		Short: "Export profiles to a CSV file",
		RunE: run(func(s *profiles.ProfileService, args []string) error {
			return s.ExportProfiles(args, decrypt, output)
		}),
	}
	export.Flags().BoolVar(&decrypt, "decrypt", false, "decrypt the profiles, the file then holds plaintext credentials")
	export.Flags().StringVarP(&output, "output", "o", "", "file to create (default <timestamp>.csv)")

	importCmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Import profiles from a CSV file",
		Args:  cobra.ExactArgs(1),
		RunE:  run(func(s *profiles.ProfileService, args []string) error { return s.ImportProfiles(args[0]) }),
	}

	about := &cobra.Command{
		Use:   "about",
		Short: "Print information about the app",
		Args:  cobra.NoArgs,
		Run:   func(*cobra.Command, []string) { app.printAbout() },
	}

	root.AddCommand(list, connect, newCmd, update, deleteCmd, cp, export, importCmd, about)
	return root
}

func first(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func (app *App) printAbout() {
	s, _ := pterm.DefaultBigText.WithLetters(
		putils.LettersFromStringWithStyle("SSH", pterm.FgRed.ToStyle()),
		putils.LettersFromStringWithStyle("MAN", pterm.FgWhite.ToStyle())).
		Srender()
	pterm.DefaultCenter.Println(s)
	pterm.DefaultCenter.
		WithCenterEachLineSeparately().
		Printf("%s - v%s\n%s\n\n"+pterm.Red("Author:")+" %s\n"+pterm.Red("Repository:")+" %s\n", app.Name, app.Version, app.Description, app.Author, app.Github)
}
