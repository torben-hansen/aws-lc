// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

package main

import (
	"bytes"
	"debug/elf"
	"strings"
	"testing"
)

func TestIsHashedSection(t *testing.T) {
	for name, want := range map[string]bool{
		".text":                   true,
		".text.unlikely":          true,
		".rodata":                 true,
		".rodata.str1.1":          true,
		".text.awslc_bcm_support": false,
		".awslc_bcm_hash":         false,
		".data":                   false,
		".bss":                    false,
		".eh_frame":               false,
		".init_array":             false,
	} {
		if got := isHashedSection(name); got != want {
			t.Errorf("isHashedSection(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestClassifyX86(t *testing.T) {
	pc32 := uint32(elf.R_X86_64_PC32)
	tests := []struct {
		name string
		typ  uint32
		code []byte // The relocation applies at the end of |code|.
		want relocKind
	}{
		// leaq sym(%rip), %rax
		{"lea", pc32, []byte{0x48, 0x8d, 0x05}, relocAddress},
		// movl sym(%rip), %eax
		{"load", pc32, []byte{0x8b, 0x05}, relocLoad},
		// call sym
		{"call", pc32, []byte{0x90, 0xe8}, relocBranch},
		{"plt", uint32(elf.R_X86_64_PLT32), []byte{0xe8}, relocBranch},
		{"gotpcrelx", uint32(elf.R_X86_64_REX_GOTPCRELX), []byte{0x48, 0x8b, 0x05}, relocForbidden},
		{"abs64", uint32(elf.R_X86_64_64), nil, relocForbidden},
		{"tls", uint32(elf.R_X86_64_TPOFF32), []byte{0x00, 0x00}, relocForbidden},
	}
	for _, test := range tests {
		data := append(append([]byte{}, test.code...), 0, 0, 0, 0)
		r := reloc{offset: uint64(len(test.code)), typ: test.typ}
		if got := classify(elf.EM_X86_64, &r, data); got != test.want {
			t.Errorf("%s: classify = %d, want %d", test.name, got, test.want)
		}
	}
}

func TestClassifyAArch64(t *testing.T) {
	for typ, want := range map[elf.R_AARCH64]relocKind{
		elf.R_AARCH64_CALL26:             relocBranch,
		elf.R_AARCH64_ADR_PREL_PG_HI21:   relocAddress,
		elf.R_AARCH64_ADD_ABS_LO12_NC:    relocAddress,
		elf.R_AARCH64_LDST64_ABS_LO12_NC: relocLoad,
		elf.R_AARCH64_ADR_GOT_PAGE:       relocForbidden,
		elf.R_AARCH64_LD64_GOT_LO12_NC:   relocForbidden,
		elf.R_AARCH64_ABS64:              relocForbidden,
		elf.R_AARCH64_TLSDESC_ADR_PAGE21: relocForbidden,
		elf.R_AARCH64_PREL32:             relocPCRel,
	} {
		r := reloc{typ: uint32(typ)}
		if got := classify(elf.EM_AARCH64, &r, nil); got != want {
			t.Errorf("classify(%s) = %d, want %d", typ, got, want)
		}
	}
}

func TestWriteThunk(t *testing.T) {
	for _, tc := range []struct {
		name            string
		machine         elf.Machine
		hidden          bool
		wantContains    []string
		wantNotContains []string
	}{
		{
			name:    "x86-64 redirector stub is hidden",
			machine: elf.EM_X86_64,
			hidden:  true,
			wantContains: []string{
				".globl AWSLC_bcm_redirector_malloc\n",
				".hidden AWSLC_bcm_redirector_malloc\n",
				"jmp malloc@PLT",
				".byte 0xf3,0x0f,0x1e,0xfa", // ENDBR64
			},
		},
		{
			name:    "x86-64 public thunk is not hidden",
			machine: elf.EM_X86_64,
			hidden:  false,
			wantContains: []string{
				".globl AWSLC_bcm_redirector_malloc\n",
				"jmp malloc@PLT",
			},
			// A protected or hidden public name is exactly what GNU ld
			// rejects a PC-relative relocation against in a shared object.
			wantNotContains: []string{".hidden", ".protected"},
		},
		{
			name:    "aarch64 branches instead of jumping",
			machine: elf.EM_AARCH64,
			hidden:  false,
			wantContains: []string{
				"\tb malloc\n",
				"hint #34", // BTI c
				".p2align 2",
			},
			wantNotContains: []string{".hidden", "jmp"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			writeThunk(&buf, tc.machine, "AWSLC_bcm_redirector_malloc", "malloc", tc.hidden)
			got := buf.String()
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("output is missing %q:\n%s", want, got)
				}
			}
			for _, unwanted := range tc.wantNotContains {
				if strings.Contains(got, unwanted) {
					t.Errorf("output unexpectedly contains %q:\n%s", unwanted, got)
				}
			}
			if !strings.Contains(got, ".type AWSLC_bcm_redirector_malloc, %function") {
				t.Errorf("output is missing the symbol type:\n%s", got)
			}
		})
	}
}
