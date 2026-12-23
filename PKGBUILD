# Maintainer: Alessio Deiana <adeiana@gmail.com>
pkgname=authd
pkgver=0.3.0
pkgrel=1
pkgdesc="Privilege escalation daemon for Wayland (polkit replacement)"
arch=('x86_64')
url="https://github.com/adeiana/authd"
license=('MIT')
depends=('systemd')
makedepends=('cargo')
install=authd.install
source=()

build() {
    cd "$startdir"
    cargo build --release --locked
}

package() {
    cd "$startdir"
    ./install-files.sh "$pkgdir"

    # Example policy
    install -Dm644 etc/authd/policies.d/gparted.toml "$pkgdir/usr/share/authd/examples/gparted.toml"
}
