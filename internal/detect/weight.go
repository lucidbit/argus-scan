package detect

// Weights are estimates for limiting retained state, not heap measurements.
// Count fixed overhead as well as strings, including repeated examples that
// will appear in multiple sections of a report.
func stringsWeight(values []string) int64 {
	var n int64
	for _, s := range values {
		n += 64 + int64(len(s))
	}
	return n
}

func (e Example) weight() int64 {
	return 256 + int64(len(e.Where)+len(e.Method)+len(e.Path)+len(e.URI)+len(e.Agent))
}

func exampleWeight(examples []Example) int64 {
	var n int64
	for _, e := range examples {
		n += e.weight()
	}
	return n
}

func (p *Probe) Weight() int64 {
	return 512 + int64(len(p.ip)+len(p.description)) + exampleWeight(p.examples)
}

func (v *Visit) Weight() int64 {
	n := 2048 + int64(len(v.IP)+len(v.Variation.Endpoint))
	n += stringsWeight(v.ClientOrder) + stringsWeight(v.Posing) + stringsWeight(v.Reasons)
	n += exampleWeight(v.Examples)
	for _, group := range [][]Evidence{v.Evidence, v.Hints} {
		for _, e := range group {
			n += 256 + int64(len(e.What)) + exampleWeight(e.Examples)
		}
	}
	if x := v.Exposure; x != nil {
		n += stringsWeight(x.SignedOrder) + stringsWeight(x.TriedOrder) + stringsWeight(x.Accounts)
		n += exampleWeight(x.Users) + exampleWeight(x.Large)
		for _, leak := range x.Leaks {
			n += 128 + leak.weight()
		}
		for _, key := range x.Tokens {
			n += 128
			if key.Name != nil {
				n += int64(len(*key.Name))
			}
		}
	}
	return n
}
