// Package minmaxheap stands in for github.com/esote/minmaxheap in the source package of scripts/srpm.sh.
//
// Why: that module is under CC0-1.0, which Fedora does not accept for code, and COPR builds only what Fedora accepts. bd
// has it through Dolt's search in vector indexes (go/store/prolly/tree/proximity_map.go), which bd does not use. This file
// was written for PartnerIT without that module's code, with the three functions Dolt calls. It keeps the elements sorted instead of in a heap:
// slower for long lists, but Dolt's lists are as long as the number of results asked for.
//
// SPDX-License-Identifier: AGPL-3.0-only
package minmaxheap

import "container/heap"

// Interface is what a list must have; Push and Pop work at its end.
type Interface = heap.Interface

// Push adds an element.
func Push(h Interface, x interface{}) {
	h.Push(x)
	for i := h.Len() - 1; i > 0 && h.Less(i, i-1); i-- {
		h.Swap(i, i-1)
	}
}

// Pop removes and returns the smallest element.
func Pop(h Interface) interface{} {
	for i := 1; i < h.Len(); i++ {
		h.Swap(i-1, i)
	}
	return h.Pop()
}

// PopMax removes and returns the largest element.
func PopMax(h Interface) interface{} {
	return h.Pop()
}
