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
br_range_enc32be(void *dst, const uint32_t *v, size_t num)
{
	unsigned char *buf;

	buf = dst;
    const uint32_t *v_start = v;
	size_t num_i = num;
	while (num > 0) {
		#if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$ule.i64(@, @) == 1;" 
            ,
            num, num_i
        );
#endif

        // --- 2. Buffer Pointer Invariant ---
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$eq.i64(@, $add.i64(@, $mul.i64($sub.i64(@, @), 4))) == 1;"
            ,
            buf,     // Current buf
            dst,     // Start buf
            num_i,   // Max count
            num      // Current count
        );
#endif

        // --- 3. Input Pointer (v) Invariant ---
        // Note: We use * 4 because pointers in LLVM IR are just byte addresses
        #if 0
__SMACK_code(
            "assume {:loop_invariant} "
            "$eq.i64(@, $add.i64(@, $mul.i64($sub.i64(@, @), 4))) == 1;"
            ,
            v,       // Current v
            v_start, // Start v
            num_i,   // Max count
            num      // Current count
        );
#endif
		br_enc32be(buf, *v ++);
		buf += 4;
		num--;
	}
}
