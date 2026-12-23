package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/internal/ceremony"
)

// runCeremony dispatches `agorakit ceremony <dealer|verify>`.
func runCeremony(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(os.Stderr, "usage: agorakit ceremony <subcommand> [flags]\n\nsubcommands:\n"+
			"  dealer   generate a threshold election key and one file per authority (Lite)\n"+
			"  verify   verify an authority's share against the commitments\n")
		if len(args) == 0 {
			return errors.New("ceremony: missing subcommand")
		}
		return nil
	}
	switch args[0] {
	case "dealer":
		return runCeremonyDealer(args[1:])
	case "verify":
		return runCeremonyVerify(args[1:])
	default:
		return fmt.Errorf("ceremony: unknown subcommand %q", args[0])
	}
}

const publicFileName = "public.json"

func authorityFileName(i uint64) string { return fmt.Sprintf("authority-%d.json", i) }

// runCeremonyDealer runs the Lite ceremony and writes its outcome to a
// directory: one secret file per authority and the public file.
//
// Unlike keygen it does not print shares anywhere. Each authority-<i>.json is
// meant to travel to exactly one holder; the public file goes to everyone.
func runCeremonyDealer(args []string) error {
	fl := flag.NewFlagSet("ceremony dealer", flag.ExitOnError)
	n := fl.Int("n", 5, "number of authorities")
	t := fl.Int("t", 3, "authorities needed to decrypt")
	out := fl.String("out", "", "directory to create for the files; it must not exist yet, and its parent must")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("ceremony dealer: unexpected argument %q", fl.Arg(0))
	}
	if *out == "" {
		return errors.New("ceremony dealer: --out is required")
	}
	if err := dealerPreconditions(runtime.GOOS, *out); err != nil {
		return err
	}

	g := group.NewRistretto255()
	res, err := ceremony.NewDealer().Run(context.Background(), ceremony.Params{Group: g, N: *n, T: *t, Rand: rand.Reader})
	if err != nil {
		return err
	}

	// Encode everything before touching the disk, so a failure cannot leave half
	// a ceremony behind.
	files := map[string][]byte{}
	pubData, err := ceremony.MarshalPublic(g, res.Public)
	if err != nil {
		return err
	}
	files[publicFileName] = pubData
	for _, s := range res.Shares {
		data, merr := ceremony.MarshalAuthority(g, res.Public, s)
		if merr != nil {
			return merr
		}
		files[authorityFileName(s.Index)] = data
	}
	dest, err := publishSet(*out, files)
	if err != nil {
		return fmt.Errorf("ceremony dealer: %w", err)
	}

	fmt.Printf("group:      %s\n", g.Name())
	fmt.Printf("threshold:  %d of %d\n", *t, *n)
	fmt.Printf("public key: %s\n", hex.EncodeToString(res.Public.PublicKey.Bytes()))
	fmt.Printf("wrote:      %s and %d authority files in %s\n", publicFileName, *n, dest)
	fmt.Println()
	fmt.Println("Each authority-<i>.json holds a SECRET share. Give each one to its holder")
	fmt.Println("alone, then delete it from this machine: any t of them are the decryption key.")
	fmt.Printf("Each holder checks theirs with: agorakit ceremony verify --share authority-<i>.json --public %s\n", publicFileName)
	return nil
}

const stagingPrefix = ".ceremony-staging-"

// dealerPreconditions refuses, before any key is dealt, the situations in which
// the dealer cannot keep its promises about the secret files.
//
//   - Anything but Linux and macOS. On Windows, Go does not turn mode 0600
//     into a private access-control list, so the authority files would inherit
//     whatever access the parent folder grants, and they hold a decryption
//     quorum. Linux and macOS enforce the mode and also offer the atomic
//     no-replace rename that publishSet relies on.
//   - --out already exists: a rerun must not mix old and new shares or replace
//     shares that were already handed out.
//   - The name of --out starts with the staging prefix, which is reserved so
//     that a published ceremony can never be mistaken for staging.
//   - The parent of --out does not exist: the dealer does not create folders,
//     because a folder it created would only be durable if every ancestor's
//     entry were synced too. Requiring an existing parent keeps the durability
//     promise to the one directory publishSet syncs.
//   - A staging directory sits next to --out: it belongs to a run in progress
//     or to one that was interrupted, and may hold every share of a dealing,
//     so the operator has to check and destroy it knowingly before dealing
//     again.
func dealerPreconditions(goos, out string) error {
	if goos != "linux" && goos != "darwin" {
		return fmt.Errorf("ceremony dealer: not supported on %s; run it on Linux or macOS, where the share files are private (mode 0600) and the set is published atomically", goos)
	}
	parent, base, err := resolveOut(out)
	if err != nil {
		return fmt.Errorf("ceremony dealer: %w", err)
	}
	if strings.HasPrefix(base, stagingPrefix) {
		return fmt.Errorf("ceremony dealer: --out may not start with %q, which is reserved for the dealer's staging directories", stagingPrefix)
	}
	dest := filepath.Join(parent, base)
	if _, lerr := os.Lstat(dest); lerr == nil {
		return fmt.Errorf("ceremony dealer: %s already exists; refusing to overwrite or mix shares", dest)
	} else if !errors.Is(lerr, fs.ErrNotExist) {
		return fmt.Errorf("ceremony dealer: %w", lerr)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return fmt.Errorf("ceremony dealer: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			return fmt.Errorf("ceremony dealer: %s belongs to another dealer run in progress or to an interrupted run, and may hold secret shares; make sure no run is active, then destroy it before dealing again", filepath.Join(parent, e.Name()))
		}
	}
	return nil
}

// resolveOut splits --out into the real directory the ceremony will be created
// in and the name it will have there. The last component is split off as typed,
// without lexical cleaning, and the rest is resolved with every symbolic link
// followed in order, the way the operating system resolves the path. Cleaning
// first would be wrong: for "link/../c" it gives "c", while the system goes
// through link's target and then up from there. The dealer checks, publishes,
// syncs and reports this one destination, so the rename and the sync that makes
// it durable act on the same directory and the path it prints is where the set
// really is. The parent has to exist already.
func resolveOut(out string) (parent, base string, err error) {
	trimmed := strings.TrimRight(out, string(filepath.Separator))
	if trimmed == "" {
		return "", "", errors.New("--out cannot be the root folder")
	}
	dir := "."
	base = trimmed
	if i := strings.LastIndexByte(trimmed, filepath.Separator); i >= 0 {
		dir, base = trimmed[:i], trimmed[i+1:]
		if dir == "" {
			dir = string(filepath.Separator)
		}
	}
	if base == "." || base == ".." {
		return "", "", fmt.Errorf("--out must end with the name of the new folder, not %q", base)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", fmt.Errorf("the parent folder %s does not exist; create it first, the dealer does not create folders", dir)
	}
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", "", err
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("%s is not a folder", dir)
	}
	return resolved, base, nil
}

// renameDir publishes the staging directory; tests replace it to make
// publication fail after every file was written.
var renameDir = renameNoReplace

// publishSet makes the ceremony appear as a whole or not at all. It writes every
// file into a fresh staging directory next to out, which only this run owns,
// and moves that directory to out as the last step with a rename that refuses
// to replace anything (renameNoReplace): if out has appeared in the meantime,
// even as an empty directory, publication fails instead of replacing it. If
// anything fails before the rename, the staging directory and every share in it
// are removed. A process killed mid-run cannot clean up; the leftover staging
// directory is then reported by dealerPreconditions on the next run. It returns
// the path where the set was published, which resolveOut derived from out.
func publishSet(out string, files map[string][]byte) (dest string, err error) {
	parent, base, err := resolveOut(out)
	if err != nil {
		return "", err
	}
	// Publish under the resolved parent, the same directory synced below.
	dest = filepath.Join(parent, base)
	staging, err := os.MkdirTemp(parent, stagingPrefix+"*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			if rerr := os.RemoveAll(staging); rerr != nil {
				err = errors.Join(err, fmt.Errorf("removing %s: %w", staging, rerr))
			}
		}
	}()
	for name, data := range files {
		if err = writeNew(filepath.Join(staging, name), data); err != nil {
			return "", err
		}
	}
	// The files are synced; sync the directory entries too, so a crash after
	// the rename cannot leave out with some files missing.
	if err = syncDir(staging); err != nil {
		return "", fmt.Errorf("syncing the staging directory: %w", err)
	}
	if err = renameDir(staging, dest); err != nil {
		return "", fmt.Errorf("publishing the ceremony to %s: %w", dest, err)
	}
	if serr := syncDir(parent); serr != nil {
		// out is already published and complete in memory; say so, so the
		// operator does not assume nothing was written.
		return dest, fmt.Errorf("the ceremony was published to %s, but syncing %s failed, so it may not survive a crash: %w", dest, parent, serr)
	}
	return dest, nil
}

// syncDir flushes a directory's entries to disk.
func syncDir(dir string) (err error) {
	d, err := os.Open(dir) // #nosec G304 -- the dealer's own output or staging directory
	if err != nil {
		return err
	}
	defer func() {
		if cerr := d.Close(); err == nil {
			err = cerr
		}
	}()
	return d.Sync()
}

// writeNew creates path with mode 0600 and fails if it already exists: a rerun
// must not silently replace shares that were already handed out.
func writeNew(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-chosen output directory
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	// Flush to disk before the set is published by the rename.
	return f.Sync()
}

// runCeremonyVerify checks an authority's share against its commitments and,
// when given the public file, against the published ones.
func runCeremonyVerify(args []string) error {
	fl := flag.NewFlagSet("ceremony verify", flag.ExitOnError)
	share := fl.String("share", "", "the authority file to verify")
	pubPath := fl.String("public", "", "the public file; also checks the commitments are the published ones (recommended)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("ceremony verify: unexpected argument %q", fl.Arg(0))
	}
	if *share == "" {
		return errors.New("ceremony verify: --share is required")
	}

	data, err := os.ReadFile(*share) // #nosec G304 -- operator-chosen path
	if err != nil {
		return fmt.Errorf("ceremony verify: %w", err)
	}
	g, a, err := ceremony.ParseAuthority(data)
	if err != nil {
		return fmt.Errorf("ceremony verify: %w", err)
	}
	if err = a.Verify(g); err != nil {
		return fmt.Errorf("ceremony verify: %w", err)
	}
	if *pubPath == "" {
		fmt.Printf("authority %d: the share verifies against the commitments in %s\n", a.Share.Index, *share)
		fmt.Println("note: without --public this only shows the file is self-consistent, not that the")
		fmt.Println("dealer gave everyone the same commitments.")
		return nil
	}
	pubData, err := os.ReadFile(*pubPath) // #nosec G304 -- operator-chosen path
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("ceremony verify: public file %s not found", *pubPath)
		}
		return fmt.Errorf("ceremony verify: %w", err)
	}
	_, pub, err := ceremony.ParsePublic(pubData)
	if err != nil {
		return fmt.Errorf("ceremony verify: %w", err)
	}
	if !a.SameCommitments(pub) || a.N != pub.N || a.T != pub.T {
		return fmt.Errorf("ceremony verify: the commitments in %s are not the published ones in %s", *share, *pubPath)
	}
	fmt.Printf("authority %d: the share verifies against the published commitments (%d of %d)\n", a.Share.Index, pub.T, pub.N)
	return nil
}
