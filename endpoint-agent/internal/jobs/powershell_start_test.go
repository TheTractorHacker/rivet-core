package jobs

import (
	"strings"
	"testing"
)

func TestPowerShellStartsOwnBlock(t *testing.T) {
	for _, s := range []string{
		"param($a)", "PARAM\r\n(\r\n$a)", "param <# x #> ($a)", "param # x\n($a)", "param `\r\n($a)", "\ufeffparam($a)",
		"\r\n\t \u00a0param()", "# param is explained here\r\n# second\nparam()", "#requires -version 5.1\nparam()", "<# .SYNOPSIS\n # x } param\n#>\nparam()", "<##>param()", "`\r\nparam()",
		"[CmdletBinding()]param()", "[CmdletBinding(DefaultParameterSetName='a]b')]\n# c\nparam()", "[A('it''s ]')][B(\"x`\"]\")] <# ] #>\nparam()",
		"[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoid', '', Justification = \"it’s [fine]\")]\nparam()", "[A( # ]\n)]param()", "[A({ ']' })]param()", "[A(\u2018]\u2019)]param()",
		"[A(@'\nit's ]\n'@)]\nparam()", "[A(@\"\r\n5\" ]\r\n\"@)]param()",
		"using namespace System.Text\n1", "Using  Module X", "using assembly 'x.dll'", "using `\nnamespace System.Text",
		"begin{1}", "Begin\n{\n1}", "process {1}", "end<#x#>{1}", "dynamicparam{}", "clean {1}",
	} {
		if !startsOwnBlock(s) {
			t.Errorf("%q does not", s)
		}
	}
	for _, s := range []string{
		"", " \r\n", "#", "<# param()", "# param($a)", "'param($a)'", "\"param($a)\"", "param", "param $a", "param-list ($a)", "params($a)", "$param = 1", "$x = 1\nparam($a)", ";param($a)",
		"function f { param($a) $a }\nf 1", "Get-Process", "process", "Process-Data {1}", "end", "beginning {1}", "Write-Output 'begin{' ; process x", "$sb = { process { $_ } }", "1..3 | & { process { $_ } }",
		"[int]$x = 5; param", "[int]$x = 5\nWrite-Output 'using namespace'", "[CmdletBinding()]", "[CmdletBinding(", "[A('", "[A(@'\n", "[A(@'", "@\"\nbegin{1}\n\"@", "\"using namespace System.Text\"", "# using namespace System.Text\n1", "<# begin{1} #>\n1", "\ufeff'param($a)'", "[Console]::WriteLine('param(')", "[void](param)",
		"using", "using\nnamespace System.Text", "using $x", "using-thing namespace", "Import-Module x # using module", "@'\nparam($a)\n'@", "& { param($a) $a } 1", "if($true){'param('}", "`param($a)",
	} {
		if startsOwnBlock(s) {
			t.Errorf("%q does", s)
		}
	}
	// a long text is read to its start only, and one that never ends is no trouble
	if startsOwnBlock(strings.Repeat("Write-Output 'param(' ;", 100000)) || startsOwnBlock("["+strings.Repeat("[", 1000000)) {
		t.Error("found a block")
	}
}

func FuzzPowerShellStartsOwnBlock(f *testing.F) {
	f.Add("<# x #>[A('b')]param($a)")
	f.Add("[A(\"`")
	f.Add("`")
	f.Fuzz(func(t *testing.T, s string) {
		if startsOwnBlock(s) != startsOwnBlock("\n# c\n"+s) && !strings.HasPrefix(s, "\ufeff") {
			t.Errorf("%q: a comment before it changes the answer", s)
		}
	})
}
