package prefilter

// Set reports which of many literals occur in a text, in one pass over the
// text. It is an Aho-Corasick automaton over lowercase ASCII literals, as New
// derives them. The text is folded to lowercase while it is read, so callers
// never allocate a lowered copy.
type Set struct {
	class [256]uint8
	width int
	next  []int32   // the transition for state s and class c is next[s*width+c]
	out   [][]int32 // the literals that end in each state, through failure links too
	n     int
}

// NewSet compiles ASCII literals, as Fold returns them, ignoring case. An
// empty literal can never be required, so it never reports a match.
func NewSet(literals []string) *Set {
	s := &Set{n: len(literals)}
	literals = append([]string(nil), literals...)
	for i, lit := range literals {
		literals[i] = lowerASCII(lit)
	}
	for _, lit := range literals {
		for i := 0; i < len(lit); i++ {
			b := lit[i]
			if s.class[b] == 0 {
				s.width++
				s.class[b] = uint8(s.width)
			}
		}
	}
	s.width++ // class 0 holds every byte that no literal contains
	for b := 'A'; b <= 'Z'; b++ {
		s.class[b] = s.class[b+'a'-'A']
	}
	// Build the trie, then turn it into a complete transition table in
	// breadth-first order so every failure target is already final.
	goTo := []map[uint8]int32{{}}
	s.out = [][]int32{nil}
	for id, lit := range literals {
		if lit == "" {
			continue
		}
		state := int32(0)
		for i := 0; i < len(lit); i++ {
			c := s.class[lit[i]]
			nxt, ok := goTo[state][c]
			if !ok {
				nxt = int32(len(goTo))
				goTo = append(goTo, map[uint8]int32{})
				s.out = append(s.out, nil)
				goTo[state][c] = nxt
			}
			state = nxt
		}
		s.out[state] = append(s.out[state], int32(id))
	}
	s.next = make([]int32, len(goTo)*s.width)
	fail := make([]int32, len(goTo))
	queue := make([]int32, 0, len(goTo))
	for c := 0; c < s.width; c++ {
		if nxt, ok := goTo[0][uint8(c)]; ok {
			s.next[c] = nxt
			queue = append(queue, nxt)
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		s.out[state] = append(s.out[state], s.out[fail[state]]...)
		for c := 0; c < s.width; c++ {
			if nxt, ok := goTo[state][uint8(c)]; ok {
				fail[nxt] = s.next[int(fail[state])*s.width+c]
				s.next[int(state)*s.width+c] = nxt
				queue = append(queue, nxt)
			} else {
				s.next[int(state)*s.width+c] = s.next[int(fail[state])*s.width+c]
			}
		}
	}
	return s
}

// Len is the number of literals the set was built with.
func (s *Set) Len() int { return s.n }

// Append adds to dst the index of every literal that occurs in text,
// ignoring the case of ASCII letters. A literal can appear more than once.
func (s *Set) Append(dst []int32, text string) []int32 {
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = s.next[int(state)*s.width+int(s.class[text[i]])]
		if out := s.out[state]; len(out) > 0 {
			dst = append(dst, out...)
		}
	}
	return dst
}

// lowerASCII lowers ASCII letters only, so that a byte outside ASCII, such
// as the one in a filter that ASCII text can never match, stays as it is.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
