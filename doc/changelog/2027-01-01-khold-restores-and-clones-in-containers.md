- **khold restores and clones run end to end in containers.** khold_node
  now reads a restored volume's snapshot or image from the stores it is
  configured with. The snapshot container scenario goes on to clone a
  volume and restore a snapshot while the source is overwritten, and
  checks that both read back the moment they were made, during and after
  the copy; a fast restore attaches only once copied. The scenario found
  that the controller sent clone requests no server could accept, which
  is fixed (khold task 28d).
