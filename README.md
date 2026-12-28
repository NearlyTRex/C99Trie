# C99 Trie Library

This is a fast, efficient [trie](https://en.wikipedia.org/wiki/Trie)
implementation. It serves well as a string-key hash table. No
operation is recursive, so long keys cannot overflow the call stack.

## API

See `trie.h` for complete API documentation.

~~~c
struct trie *trie_create(void);
int          trie_free(struct trie *trie);
void        *trie_search(const struct trie *trie, const char *key);
int          trie_insert(struct trie *trie, const char *key, void *data);
int          trie_replace(struct trie *trie, const char *key, trie_replacer f, void *arg);
int          trie_visit(struct trie *trie, const char *prefix, trie_visitor v, void *arg);
int          trie_prune(struct trie *trie);
size_t       trie_count(struct trie *trie, const char *prefix);
size_t       trie_size(struct trie *trie);

/* Iterator */
struct trie_it *trie_it_create(struct trie *, const char *prefix);
int             trie_it_next(struct trie_it *);
const char     *trie_it_key(struct trie_it *);
void           *trie_it_data(struct trie_it *);
int             trie_it_done(struct trie_it *);
int             trie_it_error(struct trie_it *);
void            trie_it_free(struct trie_it *);
~~~
