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
br_i31_decode(uint32_t *x, const void *src, size_t len)
{
	const unsigned char *buf;
	size_t u, v;
	uint32_t acc;
	int acc_len;

	// Added for SWoosHH
	size_t total_bits = len * 8;
    size_t R = total_bits % 31;

	buf = src;
	u = len;
	v = 1;
	acc = 0;
	acc_len = 0;
	while (u > 0) { // u >= 0 and u <= len, v >= 1 and v < 
		#if 0
__SMACK_code(
            "assume {:loop_invariant} {:custom \"br_i31_decode\"} {:buf @} {:R @} {:len @} {:u @} {:v @} {:acc @} {:acc_len @} {:mem_map MEM(@)}"
            "$and.i1("
                // --- PART 1: Bit Conservation Invariant ---
                // Formula: 8 * (len - u) == 31 * (v - 1) + acc_len
                "$eq.i64("
                    "$add.i64("
                        "$mul.i64($sub.i64(@, 1), 31), " // (v - 1) * 31
                        "$zext.i32.i64(@)"               // + acc_len
                    "), "
                    "$mul.i64($sub.i64(@, @), 8)"        // == (len - u) * 8
                "), "
        
                // --- PART 2: Accumulator Consistency ---
                // REMOVED: "$ne.i64(@, 0)" wrapper. 
                // We now assert that 'acc' matches memory at ALL times (even inside the loop).
                
                "$or.i1("
                    // Case A: R == 0 (acc must be 0)
                    "$and.i1("
                        "$eq.i64(@, 0), "
                        "$eq.i32(@, 0)"
                    "), "
        
                    "$or.i1("
                        // Case B: Small (0 < R <= 8) -> Read buf[0]
                        "$and.i1("
                            "$ule.i64(@, 8), "
                            "$eq.i32(@, "
                                "$lshr.i32("
                                    "$zext.i8.i32($load.i8(MEM(@), @)), " 
                                    "$sub.i32(8, $trunc.i64.i32(@))"      
                                ")"
                            ")"
                        "), "
        
                        "$or.i1("
                            // Case C: Medium (8 < R <= 16) -> Read buf[0], buf[1]
                            "$and.i1("
                                "$ule.i64(@, 16), "
                                "$eq.i32(@, $or.i32("
                                    "$shl.i32("
                                        "$zext.i8.i32($load.i8(MEM(@), @)), " 
                                        "$sub.i32($trunc.i64.i32(@), 8)"      
                                    "), "
                                    "$lshr.i32("
                                        "$zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), " 
                                        "$sub.i32(16, $trunc.i64.i32(@))"     
                                    ")"
                                "))"
                            "), "
        
                            "$or.i1("
                                // Case D: Large (16 < R <= 24) -> Read buf[0]..buf[2]
                                "$and.i1("
                                    "$ule.i64(@, 24), "
                                    "$eq.i32(@, $or.i32("
                                        "$shl.i32($zext.i8.i32($load.i8(MEM(@), @)), $sub.i32($trunc.i64.i32(@), 8)), " 
                                        "$or.i32("
                                            "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), $sub.i32($trunc.i64.i32(@), 16)), " 
                                            "$lshr.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 2))), $sub.i32(24, $trunc.i64.i32(@)))"  
                                        ")"
                                    "))"
                                "), "
        
                                // Case E: Max (R > 24) -> Read buf[0]..buf[3]
                                "$eq.i32(@, $or.i32("
                                    "$shl.i32($zext.i8.i32($load.i8(MEM(@), @)), $sub.i32($trunc.i64.i32(@), 8)), " 
                                    "$or.i32("
                                        "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), $sub.i32($trunc.i64.i32(@), 16)), " 
                                        "$or.i32("
                                            "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 2))), $sub.i32($trunc.i64.i32(@), 24)), " 
                                            "$lshr.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 3))), $sub.i32(32, $trunc.i64.i32(@)))"  
                                        ")"
                                    ")"
                                "))"
                            ")"
                        ")"
                    ")"
                ")"
            ") == 1;", 
        
            // --- Arguments ---
            
            // Attributes
            buf, R, len, u, v, acc, acc_len, buf,
        
            // Part 1: Bit Conservation (v, acc_len, len, u)
            v, acc_len, len, u,
        
            // Part 2: Accumulator Consistency
            // REMOVED: u (The argument for $ne.i64 is gone)
            
            // Case A
            R, acc,
            
            // Case B
            R, acc, buf, buf, R,
            
            // Case C
            R, acc, buf, buf, R, buf, buf, R,
            
            // Case D
            R, acc, buf, buf, R, buf, buf, R, buf, buf, R,
            
            // Case E
            acc, buf, buf, R, buf, buf, R, buf, buf, R, buf, buf, R
        );
#endif
		u--;
		uint32_t b;

		b = buf[u];
		acc |= (b << acc_len);
        declassified_out(__SMACK_value(acc));
		acc_len += 8;
		if (acc_len >= 31) {
			x[v ++] = acc & (uint32_t)0x7FFFFFFF; // v in [1, 32]
			acc_len -= 31; // its [1, 33] after v is incremented though 
			acc = b >> (8 - acc_len);
		} // v < u // 4
	} // TODO: Loop invariant needed
    declassified_out(__SMACK_value(acc));
	if (acc_len != 0) {
		x[v ++] = acc;
	}
	x[0] = br_i31_bit_length(x + 1, v - 1);
}
