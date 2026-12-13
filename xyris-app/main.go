package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"xyris-app/core"
	"xyris-app/tui"
)

func defaultKeyPath() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(homeDir, ".xyris", "keys", "xyris_rsa_key")
}

var (
	sessionMgr *core.SessionManager
	cancelFlag *atomicBool
)

type atomicBool struct {
	v int32
}

func (a *atomicBool) Load() bool {
	return atomic.LoadInt32(&a.v) != 0
}

func (a *atomicBool) Store(val bool) {
	var v int32
	if val {
		v = 1
	}
	atomic.StoreInt32(&a.v, v)
}

// getPassphrase securely retrieves a passphrase from multiple sources in priority order:
// 1. Environment variable (XYRIS_MASTER_PASSPHRASE or XYRIS_PASSPHRASE)
// 2. Stdin (if value is "-" - reads one line)
// 3. Interactive secure prompt (no echo, uses golang.org/x/term)
// 4. Explicit flag value (fallback)
func getPassphrase(cmd *cobra.Command, flagName, envName string) (string, error) {
	// 1. Check environment variable
	if envVal := os.Getenv(envName); envVal != "" {
		return envVal, nil
	}

	// 2. Check if explicitly provided via flag
	flagVal, _ := cmd.Flags().GetString(strings.TrimPrefix(flagName, "--"))
	if flagVal != "" && flagVal != "-" {
		return flagVal, nil
	}

	// 3. If flag is "-", read from stdin (for piped input)
	if flagVal == "-" {
		reader := bufio.NewReader(os.Stdin)
		pass, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(pass), nil
	}

	// 4. Interactive secure prompt (no echo) - only if TTY available
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Enter passphrase: ")
		passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr, "")
		if err != nil {
			return "", err
		}
		return string(passBytes), nil
	}

	// 5. No TTY available and no explicit input - return empty
	return "", nil
}

var rootCmd = &cobra.Command{
	Use:   "xyris",
	Short: "Xyris - Hybrid encryption CLI/TUI",
	Long:  `Xyris provides hybrid RSA-4096 + AES-256-GCM encryption for files and folders.`,
	Run: func(cmd *cobra.Command, args []string) {
		if len(args) == 0 {
			// Launch TUI
			launchTUI()
		}
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	sessionMgr = core.NewSessionManager()
	cancelFlag = &atomicBool{}

	rootCmd.PersistentFlags().StringP("key", "k", defaultKeyPath(), "Path to RSA private key")
	rootCmd.PersistentFlags().StringP("passphrase", "p", "", "Private key passphrase (required)")

	keygenCmd.Flags().Uint("bits", 4096, "Key size in bits")
	keygenCmd.Flags().String("format", "pem", "Key format: pem")
	keygenCmd.Flags().String("out", ".", "Output directory")
	keygenCmd.Flags().String("master-passphrase", "", "Master passphrase to encrypt private key (required, use '-' for stdin, or set XYRIS_MASTER_PASSPHRASE env)")

	encryptCmd.Flags().String("passphrase", "", "Private key passphrase (required, use '-' for stdin, or set XYRIS_PASSPHRASE env)")
	encryptCmd.Flags().String("p", "", "Private key passphrase (shorthand)")

	decryptCmd.Flags().String("passphrase", "", "Private key passphrase (required)")
	decryptCmd.Flags().String("p", "", "Private key passphrase (shorthand)")

	rootCmd.AddCommand(encryptCmd)
	rootCmd.AddCommand(decryptCmd)
	rootCmd.AddCommand(keygenCmd)
	rootCmd.AddCommand(statusCmd)
}

func getSession(cmd *cobra.Command) (*core.SessionManager, error) {
	keyPath, _ := cmd.Flags().GetString("key")
	
	if keyPath == "" {
		return nil, fmt.Errorf("private key path required (--key)")
	}

	passphrase, err := getPassphrase(cmd, "--passphrase", "XYRIS_PASSPHRASE")
	if err != nil {
		return nil, fmt.Errorf("error reading passphrase: %w", err)
	}
	if passphrase == "" {
		return nil, fmt.Errorf("passphrase is required")
	}

	if err := sessionMgr.Unlock(keyPath, passphrase); err != nil {
		return nil, err
	}

	return sessionMgr, nil
}

func launchTUI() {
	app := tui.NewApp(sessionMgr)
	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Error running TUI:", err)
		os.Exit(1)
	}
}

func runKeygen(cmd *cobra.Command, args []string) {
	bits, _ := cmd.Flags().GetUint("bits")
	format, _ := cmd.Flags().GetString("format")
	outDir, _ := cmd.Flags().GetString("out")

	if format != "pem" {
		fmt.Fprintln(os.Stderr, "Only PEM format supported currently")
		os.Exit(1)
	}

	masterPassphrase, err := getPassphrase(cmd, "--master-passphrase", "XYRIS_MASTER_PASSPHRASE")
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error reading passphrase:", err)
		os.Exit(1)
	}
	if masterPassphrase == "" {
		fmt.Fprintln(os.Stderr, "Error: master passphrase is required")
		os.Exit(1)
	}

	fmt.Printf("Generating %d-bit RSA key pair...\n", bits)
	if err := core.KeygenRSA(uint32(bits), format, outDir+"/xyris_rsa_key", outDir+"/xyris_rsa_key.pub", masterPassphrase); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Private key: %s/xyris_rsa_key\n", outDir)
	fmt.Printf("Public key:  %s/xyris_rsa_key.pub\n", outDir)
	fmt.Println("Private key encrypted with master passphrase")
}

var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Generate RSA key pair",
	Run:   func(cmd *cobra.Command, args []string) { runKeygen(cmd, args) },
}

var encryptCmd = &cobra.Command{
	Use:   "encrypt <source> [destination]",
	Short: "Encrypt a file or folder",
	Args:  cobra.RangeArgs(1, 2),
	Run:   func(cmd *cobra.Command, args []string) { runEncrypt(cmd, args) },
}

var decryptCmd = &cobra.Command{
	Use:   "decrypt <source> [destination]",
	Short: "Decrypt a file or folder",
	Args:  cobra.RangeArgs(1, 2),
	Run:   func(cmd *cobra.Command, args []string) { runDecrypt(cmd, args) },
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show session status",
	Run:   func(cmd *cobra.Command, args []string) { runStatus() },
}

func runEncrypt(cmd *cobra.Command, args []string) {
	keyPath, _ := cmd.Flags().GetString("key")
	keyPathShort, _ := cmd.Flags().GetString("k")

	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: xyris encrypt <source> [dest]")
		os.Exit(1)
	}

	src := args[0]
	dst := ""
	if len(args) > 1 {
		dst = args[1]
	}

	k := keyPath
	if k == "" {
		k = keyPathShort
	}

	sm, err := getSession(cmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer sm.Lock()

	fmt.Printf("Encrypting: %s\n", src)
	session := sm.GetSession()
	if session == nil {
		fmt.Fprintln(os.Stderr, "Failed to get session")
		os.Exit(1)
	}

	// Check if source is a directory
	info, err := os.Stat(src)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if dst == "" {
		if info.IsDir() {
			dst = src
		} else {
			dst = src + ".xyris"
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if info.IsDir() {
		err = session.EncryptFolder(src, dst, func(current, total uint64, path string) {
			if total > 0 {
				pct := float64(current) / float64(total) * 100
				fmt.Printf("\r%s: %.1f%% (%d/%d bytes)", filepath.Base(path), pct, current, total)
			} else {
				fmt.Printf("\r%s: %d bytes", filepath.Base(path), current)
			}
		})
	} else {
		err = session.EncryptFile(src, dst, func(current, total uint64, path string) {
			if total > 0 {
				pct := float64(current) / float64(total) * 100
				fmt.Printf("\r%s: %.1f%% (%d/%d bytes)", filepath.Base(path), pct, current, total)
			} else {
				fmt.Printf("\r%s: %d bytes", filepath.Base(path), current)
			}
		})
		// Delete original file after successful encryption
		if err == nil {
			os.Remove(src)
		}
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("\nEncryption complete!")
}

func runDecrypt(cmd *cobra.Command, args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: xyris decrypt <source> [dest]")
		os.Exit(1)
	}

	src := args[0]
	dst := ""
	if len(args) > 1 {
		dst = args[1]
	} else {
		// For in-place decryption, use the same path
		dst = src
	}

	fmt.Printf("Decrypting: %s\n", src)
	sm, err := getSession(cmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer sm.Lock()

	session := sm.GetSession()
	if session == nil {
		fmt.Fprintln(os.Stderr, "Failed to get session")
		os.Exit(1)
	}

	// Check if source is a directory
	info, statErr := os.Stat(src)
	if statErr != nil {
		fmt.Fprintln(os.Stderr, statErr)
		os.Exit(1)
	}

	if info.IsDir() {
		err = session.DecryptFolder(src, dst, func(current, total uint64, path string) {
			if total > 0 {
				pct := float64(current) / float64(total) * 100
				fmt.Printf("\r%s: %.1f%% (%d/%d bytes)", filepath.Base(path), pct, current, total)
			} else {
				fmt.Printf("\r%s: %d bytes", filepath.Base(path), current)
			}
		})
	} else {
		err = session.DecryptFile(src, dst, func(current, total uint64, path string) {
			if total > 0 {
				pct := float64(current) / float64(total) * 100
				fmt.Printf("\r%s: %.1f%% (%d/%d bytes)", filepath.Base(path), pct, current, total)
			} else {
				fmt.Printf("\r%s: %d bytes", filepath.Base(path), current)
			}
		})
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("\nDecryption complete!")
}

func runStatus() {
	if sessionMgr == nil {
		fmt.Println("Session: not initialized")
		return
	}

	if sessionMgr.IsUnlocked() {
		fmt.Println("Session: UNLOCKED")
	} else {
		fmt.Println("Session: LOCKED")
	}
}

func main() {
	Execute()
}