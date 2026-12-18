package pwdb

import (
	"container/heap"
	"errors"
	"sort"
)

type hnode struct {
	weight      int
	order       int
	symbol      int
	left, right *hnode
}

type hheap []*hnode

func (h hheap) Len() int { return len(h) }
func (h hheap) Less(i, j int) bool {
	if h[i].weight != h[j].weight {
		return h[i].weight < h[j].weight
	}
	return h[i].order < h[j].order
}
func (h hheap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *hheap) Push(x any)   { *h = append(*h, x.(*hnode)) }
func (h *hheap) Pop() any {
	old := *h
	n := old[len(old)-1]
	*h = old[:len(old)-1]
	return n
}

func huffmanLengths(freq [256]int) [256]uint8 {
	var lengths [256]uint8
	h := &hheap{}
	order := 0
	for sym, f := range freq {
		if f > 0 {
			*h = append(*h, &hnode{weight: f, order: order, symbol: sym})
			order++
		}
	}
	if h.Len() == 1 {
		lengths[(*h)[0].symbol] = 1
		return lengths
	}
	heap.Init(h)
	for h.Len() > 1 {
		a := heap.Pop(h).(*hnode)
		b := heap.Pop(h).(*hnode)
		heap.Push(h, &hnode{weight: a.weight + b.weight, order: order, symbol: -1, left: a, right: b})
		order++
	}
	var walk func(n *hnode, depth uint8)
	walk = func(n *hnode, depth uint8) {
		if n.left == nil {
			lengths[n.symbol] = depth
			return
		}
		walk(n.left, depth+1)
		walk(n.right, depth+1)
	}
	if h.Len() == 1 {
		walk((*h)[0], 0)
	}
	return lengths
}

func canonicalOrder(lengths [256]uint8) []int {
	var syms []int
	for s, l := range lengths {
		if l > 0 {
			syms = append(syms, s)
		}
	}
	sort.Slice(syms, func(i, j int) bool {
		if lengths[syms[i]] != lengths[syms[j]] {
			return lengths[syms[i]] < lengths[syms[j]]
		}
		return syms[i] < syms[j]
	})
	return syms
}

func canonicalCodes(lengths [256]uint8) [256]uint64 {
	var codes [256]uint64
	var code uint64
	var prev uint8
	for i, s := range canonicalOrder(lengths) {
		if i > 0 {
			code = (code + 1) << (lengths[s] - prev)
		}
		prev = lengths[s]
		codes[s] = code
	}
	return codes
}

type bitWriter struct {
	buf  []byte
	cur  byte
	bits int
}

func (w *bitWriter) write(code uint64, n int) {
	for i := n - 1; i >= 0; i-- {
		w.cur = w.cur<<1 | byte(code>>uint(i)&1)
		w.bits++
		if w.bits == 8 {
			w.buf = append(w.buf, w.cur)
			w.cur, w.bits = 0, 0
		}
	}
}

func (w *bitWriter) bytes() []byte {
	if w.bits > 0 {
		return append(w.buf, w.cur<<(8-uint(w.bits)))
	}
	return w.buf
}

type decoder struct {
	first  [64]uint64
	count  [64]int
	offset [64]int
	syms   []int
	maxLen int
}

func newDecoder(lengths [256]uint8) (*decoder, error) {
	d := &decoder{syms: canonicalOrder(lengths)}
	for _, s := range d.syms {
		l := int(lengths[s])
		if l >= 64 {
			return nil, errors.New("invalid code length")
		}
		d.count[l]++
		if l > d.maxLen {
			d.maxLen = l
		}
	}
	var code uint64
	idx := 0
	for l := 1; l <= d.maxLen; l++ {
		code <<= 1
		d.first[l] = code
		d.offset[l] = idx
		code += uint64(d.count[l])
		idx += d.count[l]
	}
	return d, nil
}

func (d *decoder) decode(data []byte, strings int) ([]byte, error) {
	var out []byte
	ends := 0
	var code uint64
	length := 0
	for _, b := range data {
		for bit := 7; bit >= 0; bit-- {
			code = code<<1 | uint64(b>>uint(bit)&1)
			length++
			if length > d.maxLen {
				return nil, errors.New("invalid compressed data")
			}
			if d.count[length] > 0 && code >= d.first[length] && code < d.first[length]+uint64(d.count[length]) {
				sym := byte(d.syms[d.offset[length]+int(code-d.first[length])])
				out = append(out, sym)
				code, length = 0, 0
				if sym == 0 {
					ends++
					if ends == strings {
						return out, nil
					}
				}
			}
		}
	}
	return nil, errors.New("invalid compressed data")
}
