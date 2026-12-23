package netown

// MainPriority is the priority of the policy rule for the main routing table.
const MainPriority = 32766

// ReservedTable reports whether the kernel uses the routing table itself.
func ReservedTable(id uint32) bool { return id >= 252 && id <= 255 }

// Reservations excludes resources used by other applications, including
// marks that are not visible in the current kernel tables.
type Reservations struct {
	Tables, Priorities []uint32
	MarkMask           uint32
}
