/* The startup app's program when it is CPython on its software disk: a version,
 * a computation, and a digest that needs an extension module and its library. */
#ifndef TM_EXPECTED
#define TM_EXPECTED "3.14.11 333833500 ab6bf96c28da2d02\n"
#endif
#ifndef TM_SCRIPT
#define TM_SCRIPT ""
#endif
#ifdef __x86_64__
#define TM_LOADER "/software/python/lib/ld-musl-x86_64.so.1"
#else
#define TM_LOADER "/software/python/lib/ld-musl-aarch64.so.1"
#endif
#define TM_ARGS TM_LOADER, "--library-path", \
    "/software/python/lib:/software/python/usr/lib", \
    "/software/python/usr/bin/python3.14", "-I", "-S", "-B", "-c", \
    "import hashlib, subprocess, sys\n" \
    "print(sys.version.split()[0], sum(n * n for n in range(1001)), " \
    "hashlib.sha384(b'tinymachines').hexdigest()[:16], flush=True)\n" TM_SCRIPT
#define TM_ENV "PYTHONHOME=/software/python/usr"
