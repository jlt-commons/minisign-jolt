/*
 * Compiles minisign's header-only SLH-DSA-SHA2-128s implementation (slh-dsa.h,
 * vendored from https://github.com/jedisct1/minisign at d5f4a15) into a shared
 * library minisign-jolt binds through jolt.ffi. The public slhdsa_* functions
 * declared in slh-dsa.h are the exported API; nothing else is added here.
 */
#define SLHDSA_IMPLEMENTATION
#include "slh-dsa.h"
