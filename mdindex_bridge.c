/*
 * mdindex_bridge.c -- the hash primitives hx's own registry does not carry.
 *
 * hx_func.c, built standalone the way mdxfind builds it, implements md5,
 * md4, sha1, sha256 and sha512 directly against OpenSSL and leaves every
 * other primitive to the caller.  hashpipe supplies them by registering its
 * compute_* functions, but those read a thread-local workspace that only
 * hashpipe has, so mdindex cannot borrow them; it registers its own against
 * the same libraries mdxfind itself calls.  Without this, 220 of the 571
 * indexable catalog expressions do not compile.
 *
 * A bridge has hashpipe's compute_* signature -- (pass, passlen, salt,
 * saltlen, dest) -- and hx_bridge_hash wraps it, handling the _bin, _hex,
 * _b64 and _uc output roles.  The salt arguments are unused here by
 * construction: a type that needs a salt is not indexable.
 *
 * Every primitive is the one mdxfind calls for the same type.  That is the
 * whole point of the file -- a second implementation that disagreed would
 * build an index of digests mdxfind never produces, and the disagreement
 * would look exactly like a wordlist that does not contain the word.
 *
 * $Revision: 1.3 $
 * $Log: mdindex_bridge.c,v $
 * Revision 1.3  2027/01/01 21:31:14  dlr
 * The bridge is now hx_types.h, shared with hashpipe and mdxfind. BLAKE2B256 and BLAKE2B512 become indexable.
 *
 * Revision 1.2  2026/10/20 12:56:48  dlr
 * Add lm, mysql3 and murmur64a. lm comes from lm.a, the library mdxfind links, with the upper-case and 14-byte truncation mdxfind applies before the call. mysql3 and murmur64a have no library and are transcribed from mdxfind.c, the only two primitives here that are not a call into someone elses code; both are frozen legacy algorithms so there is no moving target to drift from. Both are eight bytes, shorter than the index key, and are bridged for the types that nest them inside a full-width digest; mdindex refuses the bare forms on width.
 *
 * Revision 1.1  2026/10/20 02:29:21  dlr
 * Initial revision. The hash primitives hx's own registry does not carry, bridged to the libraries mdxfind itself calls.
 *
 */

#include "hx_types.h"
