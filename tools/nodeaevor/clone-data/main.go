// Offline operator tool: never starts, stops or modifies an existing server file.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage09clone"
	"io"
	"os"
)

func main() {
	root := flag.String("volumes", "", "canonical Wings volumes root")
	source := flag.String("source-snapshot", "", "canonical offline source snapshot root for version 2 plans")
	export := flag.String("export-package", "", "exclusive private portable archive path")
	importPath := flag.String("import-package", "", "private portable archive path")
	packageSHA := flag.String("package-sha256", "", "independently verified archive SHA-256")
	staging := flag.String("staging", "", "private staging directory for portable import")
	plan := flag.String("plan", "", "reviewed Panel JSON plan")
	digest := flag.String("sha256", "", "exact plan SHA-256")
	uid := flag.Int("uid", -1, "destination server user UID")
	gid := flag.Int("gid", -1, "destination server group GID")
	offline := flag.Bool("confirmed-offline", false, "attest Wings and both server volumes are offline and no other writer can access them")
	flag.Parse()
	if !*offline || *plan == "" {
		fmt.Fprintln(os.Stderr, "refused: review the plan and stop Wings and both servers first")
		os.Exit(1)
	}
	f, err := os.Open(*plan)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open reviewed plan")
		os.Exit(1)
	}
	data, err := io.ReadAll(io.LimitReader(f, 524289))
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read reviewed plan")
		os.Exit(1)
	}
	p, err := stage09clone.Decode(data, *digest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *export != "" && *importPath != "" {
		fmt.Fprintln(os.Stderr, "choose one package operation")
		os.Exit(1)
	}
	if *export != "" {
		r, e := stage09clone.ExportPortable(context.Background(), *root, *export, p, *offline)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return
	}
	var receipt stage09clone.Receipt
	if *importPath != "" {
		receipt, err = stage09clone.ImportPortable(context.Background(), *importPath, *packageSHA, *staging, *root, p, *uid, *gid, *offline)
	} else if p.Version == 2 {
		receipt, err = stage09clone.ExecuteBetween(context.Background(), *source, *root, p, *uid, *gid, *offline)
	} else {
		receipt, err = stage09clone.Execute(context.Background(), *root, p, *uid, *gid, *offline)
	}
	_ = json.NewEncoder(os.Stdout).Encode(receipt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "clone failed; keep destination offline and inspect any private partial tree:", err)
		os.Exit(1)
	}
}
