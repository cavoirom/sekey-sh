class SekeySh < Formula
  desc "Manage non-exportable SSH keys on macOS"
  homepage "https://github.com/cavoirom/sekey-sh"
  url "https://github.com/cavoirom/sekey-sh/archive/refs/tags/0.2.0.tar.gz"
  sha256 "75a389357ad6aab0955f0ff359b92b0d60e6dc1d8e1373b253e62cbafc57a166"
  license "Unlicense"

  option "with-p384", "Build the P-384 SSH provider"

  depends_on macos: :tahoe

  def install
    system "make", build.with?("p384") ? "p384" : "all"
    bin.install "build/sekey.sh"
    libexec.install "build/sekey-pkcs11.dylib" if build.with?("p384")
  end

  def caveats
    return unless build.with?("p384")

    <<~EOS
      To enable P-384 or update it after an upgrade, install the provider where Apple’s SSH agent can load it:
        sudo mkdir -p -m 755 /usr/local/lib \\
            && sudo install -o root -g wheel -m 755 \\
                "#{opt_libexec}/sekey-pkcs11.dylib" \\
                "/usr/local/lib/sekey-pkcs11.dylib"
    EOS
  end

  test do
    assert_equal "sekey.sh #{version}", shell_output("#{bin}/sekey.sh --version").chomp
    assert_equal (libexec/"sekey-pkcs11.dylib").file?, shell_output("#{bin}/sekey.sh -h").include?("--p384")
  end
end
