package im

// Buffered exposes the bytes a Report holds between messages to the tests.
func (r *Report) Buffered() int { return r.buffered() }

// Messages drains a report.
func (r *Report) Messages() ([][]byte, error) {
	var out [][]byte
	for !r.Done() {
		b, err := r.Next()
		if err != nil {
			return out, err
		}
		out = append(out, b)
	}
	return out, nil
}

// EncodeEventRecord is the EventReportIB a report carries for r.
func EncodeEventRecord(r *EventRecord) ([]byte, error) { return r.encode() }
