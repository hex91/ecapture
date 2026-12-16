// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package openssl

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"strings"

	"github.com/ulikunitz/xz"
)

const (
	boringSSLKeylogSymbol = "_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhEE"
	maxMiniDebugInfoSize  = 32 << 20

	// boringSSLKeylogSymbolAnchor is the stable Itanium-ABI mangling prefix of
	// BoringSSL's ssl_log_secret function:
	//
	//   _ZN 4bssl 14ssl_log_secret E <parameter signature>
	//   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^
	//
	// "4bssl" is <length>namespace, "14ssl_log_secret" is <length>function name,
	// and the trailing "E" terminates the nested name. Everything after the
	// anchor is the parameter signature, which varies across BoringSSL versions
	// (e.g. Span<const uint8_t> became Span<const uint8_t, SIZE_MAX>, changing
	// the mangling to ...NS_4SpanIKhLm18446744073709551615EEE).
	//
	// Matching only the anchor makes keylog resolution resilient to such ABI
	// changes. The "14" length prefix also prevents lookalike symbols such as
	// ssl_log_secret_ex ("16ssl_log_secret_ex") from matching.
	boringSSLKeylogSymbolAnchor = "_ZN4bssl14ssl_log_secretE"
)

// findBoringSSLKeylogAddress resolves BoringSSL's internal ssl_log_secret
// function from the ELF symbol table or Android's XZ-compressed .gnu_debugdata
// symbol table. The returned value is a file offset suitable for
// UprobeOptions.Address.
func findBoringSSLKeylogAddress(path string) (uint64, error) {
	lib, err := elf.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open BoringSSL ELF: %w", err)
	}
	defer func() {
		_ = lib.Close()
	}()

	// Unstripped Linux builds keep the symbol in the ordinary symbol table.
	if symbols, err := lib.Symbols(); err == nil {
		if offset, err := boringSSLKeylogOffset(lib.Progs, symbols); err == nil {
			return offset, nil
		}
	}

	section := lib.Section(".gnu_debugdata")
	if section == nil {
		return 0, fmt.Errorf("BoringSSL ELF has no %s symbol and no .gnu_debugdata section", boringSSLKeylogSymbol)
	}
	compressed, err := section.Data()
	if err != nil {
		return 0, fmt.Errorf("read .gnu_debugdata: %w", err)
	}

	reader, err := xz.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return 0, fmt.Errorf("open .gnu_debugdata XZ stream: %w", err)
	}
	var decompressed bytes.Buffer
	if _, err := io.Copy(&decompressed, io.LimitReader(reader, maxMiniDebugInfoSize+1)); err != nil {
		return 0, fmt.Errorf("decompress .gnu_debugdata: %w", err)
	}
	if decompressed.Len() > maxMiniDebugInfoSize {
		return 0, fmt.Errorf("decompressed .gnu_debugdata exceeds %d bytes", maxMiniDebugInfoSize)
	}

	miniDebug, err := elf.NewFile(bytes.NewReader(decompressed.Bytes()))
	if err != nil {
		return 0, fmt.Errorf("parse .gnu_debugdata ELF: %w", err)
	}
	defer func() {
		_ = miniDebug.Close()
	}()

	symbols, err := miniDebug.Symbols()
	if err != nil {
		return 0, fmt.Errorf("read .gnu_debugdata symbols: %w", err)
	}
	return boringSSLKeylogOffset(lib.Progs, symbols)
}

func boringSSLKeylogOffset(programs []*elf.Prog, symbols []elf.Symbol) (uint64, error) {
	// Prefer the stable structured anchor: it binds namespace + exact function
	// name + name terminator, and is immune to parameter-signature mangling
	// changes (the root cause of the Android 15 / Pixel 6 failure).
	var candidates []elf.Symbol
	for _, symbol := range symbols {
		if elf.ST_TYPE(symbol.Info) == elf.STT_FUNC &&
			strings.HasPrefix(symbol.Name, boringSSLKeylogSymbolAnchor) {
			candidates = append(candidates, symbol)
		}
	}

	// Fallback for builds where even the namespace changed: match the bare
	// function name, but require uniqueness to avoid hooking a lookalike such
	// as ssl_log_secret_ex.
	if len(candidates) == 0 {
		for _, symbol := range symbols {
			if elf.ST_TYPE(symbol.Info) == elf.STT_FUNC &&
				strings.Contains(symbol.Name, "ssl_log_secret") {
				candidates = append(candidates, symbol)
			}
		}
	}

	if len(candidates) == 0 {
		return 0, fmt.Errorf("BoringSSL keylog symbol not found (anchor %q, legacy %q)", boringSSLKeylogSymbolAnchor, boringSSLKeylogSymbol)
	}
	if len(candidates) > 1 {
		names := make([]string, 0, len(candidates))
		for _, s := range candidates {
			names = append(names, s.Name)
		}
		return 0, fmt.Errorf("ambiguous BoringSSL keylog symbols: %v", names)
	}

	return executableFileOffset(programs, candidates[0].Value)
}

func executableFileOffset(programs []*elf.Prog, virtualAddress uint64) (uint64, error) {
	for _, program := range programs {
		if program.Type != elf.PT_LOAD || program.Flags&elf.PF_X == 0 {
			continue
		}
		if program.Vaddr <= virtualAddress && virtualAddress < program.Vaddr+program.Memsz {
			return virtualAddress - program.Vaddr + program.Off, nil
		}
	}
	return 0, fmt.Errorf("symbol address %#x is outside executable load segments", virtualAddress)
}
