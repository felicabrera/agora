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
	out := fl.String("out", "", "directory to write the files to (created if missing; existing files are never overwritten)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("ceremony dealer: unexpected argument %q", fl.Arg(0))
	}
	if *out == "" {
		return errors.New("ceremony dealer: --out is required")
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
		data, err := ceremony.MarshalAuthority(g, res.Public, s)
		if err != nil {
			return err
		}
		files[authorityFileName(s.Index)] = data
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return fmt.Errorf("ceremony dealer: %w", err)
	}
	// Refuse before writing anything if the directory already holds any of the
	// files, so a rerun cannot leave a mix of old and new shares.
	for name := range files {
		if _, err := os.Lstat(filepath.Join(*out, name)); err == nil {
			return fmt.Errorf("ceremony dealer: %s already exists in %s; refusing to overwrite shares", name, *out)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("ceremony dealer: %w", err)
		}
	}
	for name, data := range files {
		if err := writeNew(filepath.Join(*out, name), data); err != nil {
			return fmt.Errorf("ceremony dealer: %w", err)
		}
	}

	fmt.Printf("group:      %s\n", g.Name())
	fmt.Printf("threshold:  %d of %d\n", *t, *n)
	fmt.Printf("public key: %s\n", hex.EncodeToString(res.Public.PublicKey.Bytes()))
	fmt.Printf("wrote:      %s and %d authority files in %s\n", publicFileName, *n, *out)
	fmt.Println()
	fmt.Println("Each authority-<i>.json holds a SECRET share. Give each one to its holder")
	fmt.Println("alone, then delete it from this machine: any t of them are the decryption key.")
	fmt.Printf("Each holder checks theirs with: agorakit ceremony verify --share authority-<i>.json --public %s\n", publicFileName)
	return nil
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
	_, err = f.Write(data)
	return err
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
