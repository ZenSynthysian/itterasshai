from itterasshai.bridge.cyclic import MAX, cyclic, cyclic_find, looks_cyclic


def test_matches_pwntools_output():
    # pwntools: cyclic(48) and cyclic_find(b"kaaa") == 40
    assert cyclic(48) == b"aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaa"
    assert cyclic_find(b"kaaa") == 40
    assert len(set(cyclic(MAX)[i:i + 4] for i in range(0, 4000))) == 4000  # every window unique


def test_find_register_values():
    assert cyclic_find(0x6161616c6161616b & 0xFFFFFFFF) == 40
    assert looks_cyclic(0x6161616c6161616b) == 40  # saved rip overwritten with "kaaalaaa"
    assert looks_cyclic(0x616161616161616A) == -1  # "jaaaaaaa": low half is cyclic, high half isn't its continuation
    assert looks_cyclic(0x401196) == -1 and looks_cyclic(0) == -1
    assert looks_cyclic(0x6161616b, width=8) == 40  # only 4 bytes overwritten, upper bytes zero
