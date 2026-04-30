/*
 * Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
 *
 * Permission is hereby granted, free of charge, to any person obtaining 
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be 
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, 
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND 
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include "inner.h"
#include "g_header.h"

/* see inner.h */
void
br_ccopy(uint32_t ctl, void *dst, const void *src, size_t len)
{
	unsigned char *d;
	const unsigned char *s;
    size_t len_init = len;
	size_t k = __VERIFIER_nondet_size_t();

	d = dst;
	s = src;
	while (len > 0) {
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$ule.i64(@, @) == 1;", 
            
            // Arguments
            len,    // Current length
            len_init   // Initial length
        );
#endif
		#if 0
__SMACK_code(
            "assume {:loop_invariant} {:custom \"br_ccopy_functional_correctness\"} "
            "{:free_var @} {:d @} {:dst @} {:s @} {:src @} " // existing vars
            "{:k @} {:ctl @} "                               // new vars

            "$and.i1("
                // -----------------------------------------------------
                // 1. Pointer & Progress Consistency (Existing)
                // -----------------------------------------------------
                "$and.i1("
                    "$eq.i64($sub.i64(@, @), $sub.i64(@, @)), " // (d-dst) == (s-src)
                    "$eq.i64(@, $add.i64(@, $sub.i64(@, @))) "  // d == dst + (processed)
                "),"

                // -----------------------------------------------------
                // 2. Functional Correctness (New)
                //    Implication: (ctl == 1 && k < processed) ==> dst[k] == src[k]
                // -----------------------------------------------------
                "$or.i1("
                     // PREMISE NEGATION: ! (ctl == 1 && k < (len_init - len))
                     // If we haven't processed index 'k' yet, or ctl is 0, we don't care.
                     "$not.i1("
                         "$and.i1("
                             "$eq.i32(@, 1), "                 // ctl == 1
                             "$ult.i64(@, $sub.i64(@, @))"     // k < (len_init - len)
                         ")"
                     "), "

                     // CONCLUSION: M[dst + k] == M[src + k]
                     // We check that the byte at offset k matches.
                     "$eq.i8("
                         "$load.i8(MEM(@), $add.i64(@, @)), "  // load(dst + k)
                         "$load.i8(MEM(@), $add.i64(@, @)) "   // load(src + k)
                     ")"
                ")"
            ") == 1;",

            // --- ARGUMENTS ---
            // Metadata & Free Var
            k, d, dst, s, src, k, ctl,

            // 1. Pointer Consistency Args
            d, dst, s, src,            // Offset
            d, dst, len_init, len,     // Progress

            // 2. Functional Correctness Args
            // Premise:
            ctl,                       // for ctl == 1
            k, len_init, len,          // for k < processed

            // Conclusion:
            dst, dst, k,               // load(dst + k) -- Note: 1st arg is for MEM region
            src, src, k                // load(src + k)
        );
#endif
		uint32_t x, y;

		x = *s ++;
		y = *d;
		*d = MUX(ctl, x, y);
		d ++;
        len --;
	}
}
