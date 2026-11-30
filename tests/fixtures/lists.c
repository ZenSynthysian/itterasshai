// Linked structures for the linked-list plugin: singly linked, doubly linked, a tree, a cycle.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct node { long val; struct node *next; char tag[8]; };
struct dnode { struct dnode *prev; long val; struct dnode *next; };
struct tree { struct tree *left; struct tree *right; int key; };

struct node *head;
struct dnode *dhead;
struct tree *root;
struct node *ring;

static struct tree *insert(struct tree *t, int key) {
    if (!t) { t = calloc(1, sizeof *t); t->key = key; return t; }
    if (key < t->key) t->left = insert(t->left, key); else t->right = insert(t->right, key);
    return t;
}

void checkpoint(void) { puts("checkpoint"); }

int main(void) {
    for (int i = 5; i > 0; i--) {
        struct node *n = calloc(1, sizeof *n);
        n->val = i * 10; snprintf(n->tag, sizeof n->tag, "n%d", i); n->next = head; head = n;
    }
    struct dnode *prev = NULL;
    for (int i = 0; i < 3; i++) {
        struct dnode *d = calloc(1, sizeof *d);
        d->val = i; d->prev = prev; if (prev) prev->next = d; else dhead = d; prev = d;
    }
    int keys[] = {50, 30, 70, 20, 40, 60};
    for (int i = 0; i < 6; i++) root = insert(root, keys[i]);
    ring = calloc(1, sizeof *ring); ring->next = calloc(1, sizeof *ring); ring->next->next = ring; ring->val = 1; ring->next->val = 2;
    checkpoint();
    head->next->val = 999;  // changes between the two stops
    checkpoint();
    return 0;
}
