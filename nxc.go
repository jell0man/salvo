package main

// authArgs returns the CLI args nxc needs for authentication, shared by preflight
// probes and real tasks.
func authArgs(cfg Config) []string {
	args := []string{}
	if cfg.User != "" {
		args = append(args, "-u", cfg.User)
	} else if cfg.UserFile != "" {
		args = append(args, "-u", cfg.UserFile)
	}

	if cfg.Hash != "" {
		args = append(args, "-H", cfg.Hash)
	} else if cfg.Pass != "" {
		args = append(args, "-p", cfg.Pass)
	} else if cfg.PassFile != "" {
		args = append(args, "-p", cfg.PassFile)
	}

	if cfg.Domain != "" {
		args = append(args, "-d", cfg.Domain)
	}
	if cfg.LocalAuth {
		args = append(args, "--local-auth")
	}
	if cfg.Kerberos {
		args = append(args, "-k")
	}
	if cfg.KCache {
		args = append(args, "--use-kcache")
	}
	return args
}

// nxcTask builds a Task for an nxc invocation. If extra contains `-M <module>`,
// the module name is captured so it can be filtered against discovered modules.
func nxcTask(name, category, outFile, protocol, target string, cfg Config, extra ...string) Task {
	args := []string{protocol, target}
	args = append(args, authArgs(cfg)...)
	args = append(args, extra...)

	module := ""
	for i, a := range extra {
		if a == "-M" && i+1 < len(extra) {
			module = extra[i+1]
			break
		}
	}

	return Task{
		Name:     name,
		Category: category,
		Protocol: protocol,
		Module:   module,
		Command:  "nxc",
		Args:     args,
		OutFile:  outFile,
	}
}
