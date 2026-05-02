use anyhow::Result;
use tracing::info;

/// Loads the XDP pre-filter BPF object onto the specified interface.
///
/// Requires:
///   - bpf/xdp_filter.bpf.o compiled (clang -target bpf)
///   - CAP_NET_ADMIN or root
///   - Arch Linux or Kali Linux with a 5.15+ kernel
#[cfg(target_os = "linux")]
pub async fn load_xdp(interface: &str, bpf_obj: &[u8]) -> Result<()> {
    use aya::{Bpf, programs::{Xdp, XdpFlags}};

    let mut bpf = Bpf::load(bpf_obj)?;

    let program: &mut Xdp = bpf
        .program_mut("xdp_ropedoped")
        .ok_or_else(|| anyhow::anyhow!("xdp_ropedoped program not found in BPF object"))?
        .try_into()?;

    program.load()?;
    program.attach(interface, XdpFlags::default())?;

    info!("XDP program loaded on interface: {}", interface);

    // keep bpf alive until caller drops it
    Box::leak(Box::new(bpf));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn load_xdp(_interface: &str, _bpf_obj: &[u8]) -> Result<()> {
    anyhow::bail!("XDP loading requires Linux (Arch or Kali).");
}
