package main

import (
	"fmt"

	"github.com/ZSeven-W/ai-auth-local/internal/app"
	"github.com/spf13/cobra"
)

var (
	password string
	vaultPath string
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "auth",
		Short: "AI Auth Local - Secure API key management",
	}

	rootCmd.PersistentFlags().StringVar(&password, "password", "", "Vault password")
	rootCmd.PersistentFlags().StringVar(&vaultPath, "vault", "", "Vault path (default: ~/.ai-auth-local/vault.json)")

	defaultPath, _ := app.DefaultVaultPath()
	if vaultPath == "" {
		vaultPath = defaultPath
	}

	a := app.New(vaultPath)

	addCmd := &cobra.Command{
		Use:   "add <name> <key>",
		Short: "Add a new API key",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := getPassword("Vault password: ")
			if pw == "" {
				pw = password
			}
			if pw == "" {
				return fmt.Errorf("password required")
			}
			return a.Add(args[0], args[1], pw)
		},
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List all stored keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := getPassword("Vault password: ")
			if pw == "" {
				pw = password
			}
			if pw == "" {
				return fmt.Errorf("password required")
			}
			names, err := a.List(pw)
			if err != nil {
				return err
			}
			for _, n := range names {
				fmt.Println(n)
			}
			return nil
		},
	}

	getCmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Get API key value",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := getPassword("Vault password: ")
			if pw == "" {
				pw = password
			}
			if pw == "" {
				return fmt.Errorf("password required")
			}
			val, err := a.Get(args[0], pw)
			if err != nil {
				return err
			}
			fmt.Print(val)
			return nil
		},
	}

	removeCmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove an API key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := getPassword("Vault password: ")
			if pw == "" {
				pw = password
			}
			if pw == "" {
				return fmt.Errorf("password required")
			}
			return a.Remove(args[0], pw)
		},
	}

	envCmd := &cobra.Command{
		Use:   "env <name>",
		Short: "Output export command for a key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := getPassword("Vault password: ")
			if pw == "" {
				pw = password
			}
			if pw == "" {
				return fmt.Errorf("password required")
			}
			env, err := a.Env(args[0], pw)
			if err != nil {
				return err
			}
			fmt.Println(env)
			return nil
		},
	}

	rootCmd.AddCommand(addCmd, listCmd, getCmd, removeCmd, envCmd)
	rootCmd.Execute()
}

func getPassword(prompt string) string {
	if !isTerminal() {
		return ""
	}
	fmt.Print(prompt)
	var pw string
	fmt.Scanln(&pw)
	return pw
}

func isTerminal() bool {
	return false
}
