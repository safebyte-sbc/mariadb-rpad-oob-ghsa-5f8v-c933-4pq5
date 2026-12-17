package main

import "testing"

func TestAssessVersion(t *testing.T) {
	cases := []struct {
		ver, want string
	}{
		{"5.5.5-10.11.19-MariaDB-ubu2204", "likely-affected"},
		{"5.5.5-10.11.20-MariaDB-ubu2204", "patched"},
		{"10.11.6-MariaDB-0+deb12u1", "likely-affected"},
		{"5.5.5-11.4.13-MariaDB", "likely-affected"},
		{"5.5.5-11.4.14-MariaDB", "patched"},
		{"11.8.9-MariaDB", "likely-affected"},
		{"11.8.10-MariaDB", "patched"},
		{"12.3.3-MariaDB", "likely-affected"},
		{"12.3.4-MariaDB", "patched"},
		{"13.0.2-MariaDB", "likely-affected"},
		{"13.1.1-MariaDB", "likely-affected"},
		{"13.1.2-MariaDB-ubu2604", "patched"},
		{"13.2.1-MariaDB", "patched"},
		{"5.5.5-10.6.24-MariaDB-ubu2204", "likely-affected"},
		{"12.1.2-MariaDB", "likely-affected"},
		{"8.4.13", "not-affected"},
		{"8.0.46", "not-affected"},
		{"MariaDB-garbage", "unknown"},
	}
	for _, c := range cases {
		if got, _ := assessVersion(c.ver); got != c.want {
			t.Errorf("assessVersion(%q) = %s, want %s", c.ver, got, c.want)
		}
	}
}
