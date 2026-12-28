#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "trie.h"

#define EXP_TOTAL 5
#define EXP_WORDS 13

static void
die(const char *s)
{
    fprintf(stderr, "%s\n", s);
    exit(EXIT_FAILURE);
}

static uint32_t
pcg32(uint64_t s[1])
{
    uint64_t h = s[0];
    s[0] = h * UINT64_C(0x5851f42d4c957f2d) + UINT64_C(0xd737232eeccdf7ed);
    uint32_t x = ((h >> 18) ^ h) >> 27;
    unsigned r = h >> 59;
    return (x >> r) | (x << (-r & 31u));
}

static char *
generate(uint64_t *s)
{
    int min = 8;
    int max = 300;
    int len = min + pcg32(s) % (max - min);
    char *key = malloc(len + 1);
    if (!key)
        die("out of memory");
    for (int i = 0; i < len; i++)
        key[i] = 1 + pcg32(s) % 255;
    key[len] = 0;
    return key;
}

static void *
replacer(const char *key, void *value, void *arg)
{
    (void)key;
    free(value);
    return arg;
}

static void
hexprint(const char *label, const char *s)
{
    unsigned char *p = (unsigned char *)s;
    fputs(label, stdout);
    for (size_t i = 0; *p; i++)
        printf("%c%02x", i % 16 ? ' ' : '\n', *p++);
    putchar('\n');
}

static int
check_order(const char *key, void *value, void *arg)
{
    char **prev = arg;
    if (*prev && strcmp(*prev, key) >= 0) {
        hexprint("first:", *prev);
        hexprint("second:", key);
        die("FAIL: keys not ordered");
    }
    *prev = value;
    return 0;
}

struct expect {
    const char *const *keys;
    int count, seen;
    int limit; /* abort after this many keys */
};

static int
check_expect(const char *key, void *value, void *arg)
{
    struct expect *e = arg;
    if (e->seen == e->count)
        die("FAIL: visitor given too many keys");
    const char *expect = e->keys[e->seen++];
    if (strcmp(key, expect))
        die("FAIL: visitor given wrong key");
    if (value != expect)
        die("FAIL: visitor given wrong data");
    return e->seen == e->limit;
}

/* Check that exactly the keys matching a prefix are visited and counted. */
static void
check_prefix(void)
{
    static const char *const keys[] = {"ab", "abc", "abcd", "abd", "b", "xyz"};
    static const struct {
        const char *prefix;
        int first, count; /* expected range in keys[] */
    } tests[] = {
        {"",      0, 6},
        {"a",     0, 4},
        {"ab",    0, 4}, /* prefix is itself a key */
        {"abc",   1, 2},
        {"xyz",   5, 1}, /* leaf */
        {"abx",   0, 0}, /* diverges partway */
        {"xyzz",  0, 0}, /* extends past a leaf */
        {"q",     0, 0},
    };
    int nkeys = sizeof(keys) / sizeof(*keys);
    int ntests = sizeof(tests) / sizeof(*tests);

    struct trie *t = trie_create();
    if (!t)
        die("out of memory");
    for (int i = 0; i < nkeys; i++)
        if (trie_insert(t, keys[i], (void *)keys[i]))
            die("out of memory");

    for (int i = 0; i < ntests; i++) {
        int n = 0;
        struct trie_it *it = trie_it_create(t, tests[i].prefix);
        if (!it)
            die("out of memory");
        for (; !trie_it_done(it); trie_it_next(it), n++) {
            if (n == tests[i].count)
                die("FAIL: iterator visited too many keys");
            const char *expect = keys[tests[i].first + n];
            if (strcmp(trie_it_key(it), expect))
                die("FAIL: wrong key from prefix iterator");
            if (trie_it_data(it) != expect)
                die("FAIL: wrong data from prefix iterator");
        }
        if (trie_it_next(it))
            die("FAIL: finished iterator advanced");
        if (trie_it_error(it))
            die("out of memory");
        if (n != tests[i].count)
            die("FAIL: iterator missed keys");
        trie_it_free(it);

        struct expect e = {keys + tests[i].first, tests[i].count, 0, -1};
        if (trie_visit(t, tests[i].prefix, check_expect, &e))
            die("out of memory");
        if (e.seen != tests[i].count)
            die("FAIL: visitor missed keys");
        if (trie_count(t, tests[i].prefix) != (size_t)tests[i].count)
            die("FAIL: wrong count");
    }

    /* Aborting a visit is not an error. */
    struct expect e = {keys, nkeys, 0, 2};
    if (trie_visit(t, "", check_expect, &e))
        die("FAIL: aborted visit reported an error");
    if (e.seen != 2)
        die("FAIL: visit did not abort");

    /* The iterator reports whether it reached another key. */
    struct trie_it *it = trie_it_create(t, "xy");
    if (!it)
        die("out of memory");
    if (trie_it_next(it))
        die("FAIL: iterator advanced past last key");
    trie_it_free(it);
    it = trie_it_create(t, "abc");
    if (!it)
        die("out of memory");
    if (!trie_it_next(it))
        die("FAIL: iterator did not advance");
    trie_it_free(it);

    if (trie_free(t))
        die("FAIL: trie_free() failed");
}

struct replace {
    const char *key;
    void *current, *replacement;
    int calls;
};

static void *
check_replacer(const char *key, void *current, void *arg)
{
    struct replace *r = arg;
    r->calls++;
    if (strcmp(key, r->key))
        die("FAIL: replacer given wrong key");
    if (current != r->current)
        die("FAIL: replacer given wrong data");
    return r->replacement;
}

/* Check search, replacement, and removal, including of the empty key. */
static void
check_replace(void)
{
    static const char *const keys[] = {"", "a", "abc"};
    static const char *const misses[] = {"ab", "abcd", "abx", "b"};
    char v1[1], v2[1];

    struct trie *t = trie_create();
    if (!t)
        die("out of memory");
    for (int i = 0; i < (int)(sizeof(keys) / sizeof(*keys)); i++) {
        void *steps[] = {0, v1, v2, 0};
        if (trie_search(t, keys[i]))
            die("FAIL: found a key never inserted");
        for (int j = 0; j < 3; j++) {
            struct replace r = {keys[i], steps[j], steps[j + 1], 0};
            if (trie_replace(t, keys[i], check_replacer, &r))
                die("out of memory");
            if (r.calls != 1)
                die("FAIL: replacer not called exactly once");
            if (trie_search(t, keys[i]) != steps[j + 1])
                die("FAIL: replacement not stored");
        }
        if (trie_insert(t, keys[i], v1))
            die("out of memory");
    }
    for (int i = 0; i < (int)(sizeof(misses) / sizeof(*misses)); i++)
        if (trie_search(t, misses[i]))
            die("FAIL: found a key never inserted");
    if (trie_count(t, "") != sizeof(keys) / sizeof(*keys))
        die("FAIL: wrong count");
    trie_free(t);
}

/* Check that pruning releases unused branches and nothing else. */
static void
check_prune(void)
{
    char value[1];
    char deep[1024]; /* deep enough to grow the internal stack */
    memset(deep, 'x', sizeof(deep) - 1);
    deep[sizeof(deep) - 1] = 0;

    struct trie *t = trie_create();
    if (!t)
        die("out of memory");
    if (trie_insert(t, "ab", value))
        die("out of memory");
    size_t before = trie_size(t);

    /* The last two are siblings, so are pruned from the same node. */
    const char *const extra[] = {"abcd", deep, "y"};
    int nextra = sizeof(extra) / sizeof(*extra);
    for (int i = 0; i < nextra; i++)
        if (trie_insert(t, extra[i], value))
            die("out of memory");
    size_t full = trie_size(t);
    if (trie_prune(t))
        die("FAIL: trie_prune() failed");
    if (trie_size(t) != full)
        die("FAIL: trie_prune() removed a live branch");

    for (int i = 0; i < nextra; i++)
        if (trie_insert(t, extra[i], 0))
            die("out of memory");
    if (trie_prune(t))
        die("FAIL: trie_prune() failed");
    size_t after = trie_size(t);
    if (after != before) /* no node needed to grow above */
        die("FAIL: trie_prune() kept an unused branch");
    if (trie_search(t, "ab") != value || trie_count(t, "") != 1)
        die("FAIL: trie_prune() removed live key");

    /* Pruned branches can be inserted again. */
    if (trie_insert(t, "abcd", value))
        die("out of memory");
    if (trie_search(t, "abcd") != value || trie_count(t, "ab") != 2)
        die("FAIL: missing key after trie_prune()");

    if (trie_insert(t, deep, value))
        die("out of memory");
    trie_free(t);
}

int
main(void)
{
    uint64_t rng = 0xabf4206f849fdf21;
    struct trie *t = trie_create();
    if (!t)
        die("out of memory");

    check_prefix();
    check_replace();
    check_prune();

    for (int i = 0; i < 1 << EXP_TOTAL; i++) {
        long count = (1L << EXP_WORDS) + pcg32(&rng) % (1L << EXP_WORDS);
        uint64_t rngsave = rng;

        for (long j = 0; j < count; j++) {
            char *key = generate(&rng);
            if (trie_insert(t, key, key))
                die("out of memory");
        }

        /* Check that all keys are present. */
        uint64_t rngcopy = rngsave;
        for (long j = 0; j < count; j++) {
            char *key = generate(&rngcopy);
            char *r = trie_search(t, key);
            if (!r)
                die("FAIL: missing key");
            if (strcmp(r, key))
                die("FAIL: value mismatch");
            free(key);
        }

        /* Check that keys are sorted (visitor) */
        char *prev = 0;
        if (trie_visit(t, "", check_order, &prev))
            die("out of memory");

        /* Check that keys are sorted (iterator) */
        prev = 0;
        struct trie_it *it = trie_it_create(t, "");
        if (!it)
            die("out of memory");
        for (; !trie_it_done(it); trie_it_next(it)) {
            const char *key = trie_it_key(it);
            if (prev && strcmp(prev, key) >= 0)
                die("FAIL: keys not ordered");
            prev = trie_it_data(it);
        }
        if (trie_it_error(it))
            die("out of memory");
        trie_it_free(it);

        /* Remove all entries. */
        rngcopy = rngsave;
        for (long j = 0; j < count; j++) {
            char *key = generate(&rngcopy);
            if (trie_replace(t, key, replacer, 0))
                die("out of memory");
            free(key);
        }

        /* Check that all keys are gone. */
        rngcopy = rngsave;
        for (long j = 0; j < count; j++) {
            char *key = generate(&rngcopy);
            char *r = trie_search(t, key);
            if (r)
                die("FAIL: key not removed");
            free(key);
        }

        /* Print out current trie size (as progress) */
        double mb = trie_size(t) / 1024.0 / 1024.0;
        printf("%-2d trie_size() = %10.3f MiB\n", i, mb);

        /* Prune trie every quarter. */
        if (i && i % (1 << (EXP_TOTAL - 2)) == 0) {
            /* Insert a check key to make sure it survives. */
            char tmpkey[32];
            unsigned long long v = rngsave;
            snprintf(tmpkey, sizeof(tmpkey), "%llx", v);
            if (trie_insert(t, tmpkey, tmpkey))
                die("out of memory");
            if (trie_prune(t))
                die("FAIL: trie_prune() failed");
            if (trie_search(t, tmpkey) != tmpkey)
                die("FAIL: trie_prune() removed live key");
            trie_insert(t, tmpkey, 0); /* Cleanup */
        }
    }

    trie_free(t);
}
