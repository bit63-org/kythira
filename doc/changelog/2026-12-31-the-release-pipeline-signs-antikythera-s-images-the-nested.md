- **The release pipeline signs antikythera's images, the nested ones
  last.** Three antikythera images hold images the sign stage signs:
  the kvm installer (hull.efi and the helm guest's and storage VM's
  descriptors), the BlueField-2 hull-storage UKI (the storage VM's
  descriptor) and the card container (the card's two UKIs).
  `releases/sign_release.py` now signs those inner images first, runs
  antikythera's `release/assemble.sh` over the signed parts in the
  release builder (`releases/builder/assemble.sh`), and then signs what
  it makes, after checking that the same assembly over the unsigned
  parts gives the build's bytes. The build keeps antikythera's images
  in `OUT/ak`, both pools' copies are compared, the publisher takes one
  kvm installer per server model as a boot file, and the boot check
  boots hull UKIs too. Nothing changes until `releases/antikythera.ref`
  names an antikythera commit with `release/build-images.sh`.
