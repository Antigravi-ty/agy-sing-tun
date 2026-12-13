//go:build !darwin

package main

import M "github.com/sagernet/sing/common/metadata"

func resolveFlowProcess(_ string, _ M.Socksaddr, _ M.Socksaddr) (int, string) {
	return 0, ""
}
