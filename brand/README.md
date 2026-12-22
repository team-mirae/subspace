# The subspace brand

All rights reserved by Mirae Research. None of this is under the BSD license of the code:
[`TRADEMARKS.md`](../TRADEMARKS.md) says what you may do with it.

| File | Use |
|---|---|
| `logo.svg` | The logo, on light grounds |
| `logo-on-dark.svg` | The logo, on dark grounds |
| `mark.svg` | The mark alone, on light grounds, from 32px up |
| `mark-tile.svg` | The mark alone, on any ground: app icon, avatar |
| `favicon.svg` | A drawing of its own for 16 to 32px |
| `sub.svg`, `sub-asleep.svg` | Sub, on light grounds |
| `sub-tile.svg` | Sub, on any ground |

**The mark** is a node in its tranche in the mesh. On a box of 100 units the lines are 13 wide, every
gap is 9 and the node is 14 square. The lettering is Space Grotesk, "sub" in Light and "space" in Bold,
as outlines: use the files, don't set it again.

**Colours:** ink `#15171A`, paper `#F6F5F2`, red `#9F0000`. Red never sits directly on ink; on dark
grounds it is the tile.

**Sub** is 12 by 10 pixels, drawn for a terminal. The command line has the same pixels in
`client/cmd/subspace/art/sub.txt` and shows them on a first enrollment, without a command, with
`subspace version` and, asleep, on `subspace down`. Its eyes are cyan there, because red means
failure in that output. It never appears in `status` or in what a script reads.

The sign-in pages serve copies of `logo.svg`, `logo-on-dark.svg` and `favicon.svg` from
`master/web/static/`. Change both.
