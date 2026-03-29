#!/usr/bin/env python3
"""Merkle Patricia trie — Ethereum-style authenticated key-value store."""
import sys, hashlib, json

class TrieNode:
    EMPTY, LEAF, EXTENSION, BRANCH = 0, 1, 2, 3
    def __init__(self, node_type=0):
        self.type = node_type; self.key = []; self.value = None
        self.children = [None]*17  # 16 hex + value
    def hash(self):
        data = json.dumps({"t":self.type,"k":self.key,"v":self.value}, sort_keys=True)
        return hashlib.sha256(data.encode()).hexdigest()[:16]

def nibbles(key):
    result = []
    for b in key.encode(): result.extend([b >> 4, b & 0x0F])
    return result

class MerklePatriciaTrie:
    def __init__(self): self.root = None; self.db = {}
    def put(self, key, value):
        nibs = nibbles(key)
        self.root = self._insert(self.root, nibs, value)
    def get(self, key):
        nibs = nibbles(key)
        return self._search(self.root, nibs)
    def _insert(self, node, key, value):
        if node is None:
            leaf = TrieNode(TrieNode.LEAF); leaf.key = key; leaf.value = value
            return leaf
        if node.type == TrieNode.LEAF:
            common = self._common_prefix(node.key, key)
            if common == len(node.key) == len(key):
                node.value = value; return node
            branch = TrieNode(TrieNode.BRANCH)
            if len(common) < len(node.key):
                old_leaf = TrieNode(TrieNode.LEAF)
                old_leaf.key = node.key[len(common)+1:]; old_leaf.value = node.value
                branch.children[node.key[len(common)]] = old_leaf
            else: branch.children[16] = node.value
            if len(common) < len(key):
                new_leaf = TrieNode(TrieNode.LEAF)
                new_leaf.key = key[len(common)+1:]; new_leaf.value = value
                branch.children[key[len(common)]] = new_leaf
            else: branch.children[16] = value
            if common:
                ext = TrieNode(TrieNode.EXTENSION); ext.key = common
                ext.children[0] = branch; return ext
            return branch
        if node.type == TrieNode.BRANCH:
            if not key: node.children[16] = value
            else: node.children[key[0]] = self._insert(node.children[key[0]], key[1:], value)
            return node
        return node
    def _search(self, node, key):
        if node is None: return None
        if node.type == TrieNode.LEAF:
            return node.value if node.key == key else None
        if node.type == TrieNode.BRANCH:
            if not key: return node.children[16]
            return self._search(node.children[key[0]], key[1:])
        return None
    def _common_prefix(self, a, b):
        i = 0
        while i < len(a) and i < len(b) and a[i] == b[i]: i += 1
        return a[:i]
    def root_hash(self): return self.root.hash() if self.root else "empty"

def main():
    trie = MerklePatriciaTrie()
    trie.put("hello", "world"); trie.put("help", "me"); trie.put("hero", "123")
    print(f"  hello = {trie.get('hello')}")
    print(f"  help = {trie.get('help')}")
    print(f"  hero = {trie.get('hero')}")
    print(f"  missing = {trie.get('xyz')}")
    print(f"  Root hash: {trie.root_hash()}")

if __name__ == "__main__": main()
