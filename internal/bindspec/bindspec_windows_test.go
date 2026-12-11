package bindspec

import "testing"

// A drive's colon is the host directory's own; a share's name has none.
func TestSplitAfterTheDrive(t *testing.T) {
	testSplit(t, map[string]split{
		`C:\d:/g`:            {`C:\d`, []string{"/g"}, true},
		`C:/d:/g:ro`:         {`C:/d`, []string{"/g", "ro"}, true},
		`c:\:/g`:             {`c:\`, []string{"/g"}, true},
		`\\?\C:\d:/g`:        {`\\?\C:\d`, []string{"/g"}, true},
		`\\.\C:\d:/g`:        {`\\.\C:\d`, []string{"/g"}, true},
		`\??\C:\d:/g`:        {`\??\C:\d`, []string{"/g"}, true},
		`\\host\share\d:/g`:  {`\\host\share\d`, []string{"/g"}, true},
		`\\host\share:/g`:    {`\\host\share`, []string{"/g"}, true},
		`\\host\share:/g:ro`: {`\\host\share`, []string{"/g", "ro"}, true},
		`\\host\c:/g`:        {`\\host\c`, []string{"/g"}, true},
		`.\d:/g`:             {`.\d`, []string{"/g"}, true},
		`C:`:                 {"", nil, false},
		`C:\d`:               {"", nil, false},
	})
}
