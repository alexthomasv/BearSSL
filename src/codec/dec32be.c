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

/* see inner.h */
void
br_range_dec32be(uint32_t *v, size_t num, const void *src)
{
	const unsigned char *buf;

	buf = src;
	size_t num_i = num;
	uint32_t *v_start = v;

	while (num > 0) {
		// --- 1. Bounds Invariant ---
        // Ensure num does not underflow or exceed initial count
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$ule.i64(@, @) == 1;", 
            num, num_i
        );
#endif

        // --- 2. Source Buffer (buf) Invariant ---
        // buf == src + (processed_count * 4 bytes)
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$eq.i64(@, $add.i64(@, $mul.i64($sub.i64(@, @), 4))) == 1;",
            
            buf,    // Current
            src,    // Start
            num_i,  // Total
            num     // Remaining
        );
#endif

        // --- 3. Destination Pointer (v) Invariant ---
        // v == v_start + (processed_count * 4 bytes)
        // Note: Even though v is uint32_t*, LLVM pointer arithmetic 
        // in SMACK often treats addresses as bytes, matching the logic above.
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$eq.i64(@, $add.i64(@, $mul.i64($sub.i64(@, @), 4))) == 1;",
            
            v,       // Current
            v_start, // Start
            num_i,   // Total
            num      // Remaining
        );
#endif
		*v ++ = br_dec32be(buf);
		buf += 4;
		num --;
	}
}
