//go:build linux && !android

package netown

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestSelectMark(t *testing.T) {
	u := NewInventory(Reservations{MarkMask: 1 << 29})
	if _, err := u.SelectMark(1|1<<29, 0); !errors.Is(err, ErrMarkInUse) {
		t.Fatal(err)
	}
	for _, want := range []uint32{1 << 26, 1 << 31, 1, 2} {
		got, err := u.SelectMark(0, 0)
		if err != nil || got != want {
			t.Fatalf("got %#x, %v, want %#x", got, err, want)
		}
		u.UseMask(got, "test")
	}
	if got, err := u.SelectMark(0, 1<<20); err != nil || got != 1<<20 {
		t.Fatal("last choice not kept", got, err)
	}
	if got, err := u.SelectMark(0, 1<<26); err != nil || got != 4 {
		t.Fatal("taken last choice", got, err)
	}
	if _, err := u.SelectMark(1<<26, 0); !errors.Is(err, ErrMarkInUse) {
		t.Fatal(err)
	}
	u.UseMask(^uint32(0), "all")
	if _, err := u.SelectMark(0, 0); !errors.Is(err, ErrMarkInUse) {
		t.Fatal(err)
	}
}

func TestSelectTables(t *testing.T) {
	u := NewInventory(Reservations{Tables: []uint32{29100, 29105, 40000}})
	for _, tt := range []struct{ count, last, want uint32 }{
		{0, 50000, 0},
		{1, 0, 29101},
		{4, 0, 29101},
		{5, 0, 29106},
		{20000, 0, 40001},
		{4, 50000, 50000},
		{4, 39998, 29101},
		{2, 1<<32 - 1, 29101},
		{2, 251, 29101},
		{10, 250, 29106},
		{2, 250, 250},
		{1, 1<<32 - 1, 1<<32 - 1},
	} {
		if got, err := u.SelectTables(tt.count, tt.last); err != nil || got != tt.want {
			t.Errorf("%+v: %d, %v", tt, got, err)
		}
	}
	if _, err := u.SelectTable(254, 0); !errors.Is(err, ErrTableInUse) {
		t.Fatal("kernel table", err)
	}
}

func TestSelectPriorities(t *testing.T) {
	u := NewInventory(Reservations{Priorities: []uint32{100, 9000, 32760}})
	for _, tt := range []struct{ count, limit, last, want uint32 }{
		{0, MainPriority, 10, 0},
		{1, MainPriority, 0, 32765},
		{5, MainPriority, 0, 32761},
		{16, MainPriority, 0, 32744}, // no gap after the last rule
		{16, 9000, 0, 8984},
		{16, MainPriority, 20000, 20000},
		{16, 9000, 20000, 8984},
		{16, MainPriority, 8990, 32744},
	} {
		if got, err := u.SelectPriorities(tt.count, tt.limit, tt.last); err != nil || got != tt.want {
			t.Errorf("%+v: %d, %v", tt, got, err)
		}
	}
	for _, limit := range []uint32{0, 1, 5} {
		if _, err := u.SelectPriorities(5, limit, 0); !errors.Is(err, ErrPriorityInUse) {
			t.Fatal(limit, err)
		}
	}
}

func TestWholeMarkReservation(t *testing.T) {
	var full, masked RoutingRecord
	for text, row := range map[string]*RoutingRecord{`{"fwmark":"0x162"}`: &full, `{"fwmark":"0x1","fwmask":"0xff"}`: &masked} {
		if err := json.Unmarshal([]byte(text), row); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		exact func(uint32) uint32
		used  uint32
	}{{nil, ^uint32(0)}, {func(v uint32) uint32 { return v }, 0x162}} {
		u := NewInventory(Reservations{})
		u.Exact = tt.exact
		if _, err := u.UseRule("-4", 10, 11, full); err != nil {
			t.Fatal(err)
		}
		if got := usedMarks(u); got != tt.used {
			t.Fatalf("rule: %#x", got)
		}
		u = NewInventory(Reservations{})
		u.Exact = tt.exact
		u.UseFirewall(RuleLine{Text: `meta mark set 0x162 comment "mark set 0x8000"`})
		if got := usedMarks(u); got != tt.used {
			t.Fatalf("write: %#x", got)
		}
		u = NewInventory(Reservations{})
		u.Exact = tt.exact
		if _, err := u.UseRule("-6", 10, 11, masked); err != nil || usedMarks(u) != 0xff || u.Tables[11] == "" || u.Priorities[10] == "" {
			t.Fatal(u, err)
		}
	}
}

func usedMarks(u *Inventory) uint32 {
	var mask uint32
	for i, who := range u.Marks {
		if who != "" {
			mask |= 1 << i
		}
	}
	return mask
}
