//! The line in which the two probes tell each other how their NAT chooses ports.
use fluxlink_path::ExternalPorts;
use fluxlink_proto::nat::{MappingBehavior, NatFinding, PortAllocation};

use super::Result;

/// `ADDRESS MAPPING ALLOCATION`, with `-` for a characteristic without a conclusion.
pub(super) fn encode(ports: &ExternalPorts) -> String {
    let mapping = match ports.mapping {
        NatFinding::Observed(MappingBehavior::Eim) => "eim",
        NatFinding::Observed(MappingBehavior::Adm) => "adm",
        NatFinding::Observed(MappingBehavior::Apdm) => "apdm",
        NatFinding::Unknown | NatFinding::Conflicting => "-",
    };
    let allocation = match &ports.allocation {
        NatFinding::Observed(PortAllocation::Preserve) => "preserve".to_owned(),
        NatFinding::Observed(PortAllocation::FullRandom) => "random".to_owned(),
        NatFinding::Observed(PortAllocation::Sequential { delta }) => format!("step:{delta}"),
        NatFinding::Observed(PortAllocation::BlockRandom { blocks }) => {
            let blocks: Vec<_> = blocks
                .iter()
                .map(|block| format!("{}-{}", block.start(), block.end()))
                .collect();
            format!("blocks:{}", blocks.join(","))
        }
        NatFinding::Unknown | NatFinding::Conflicting => "-".to_owned(),
    };
    format!("{} {mapping} {allocation}", ports.observed)
}

pub(super) fn decode(line: &str) -> Result<ExternalPorts> {
    let mut fields = line.split(' ');
    let (Some(observed), Some(mapping), Some(allocation), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err("malformed external ports".into());
    };
    let mapping = match mapping {
        "eim" => NatFinding::Observed(MappingBehavior::Eim),
        "adm" => NatFinding::Observed(MappingBehavior::Adm),
        "apdm" => NatFinding::Observed(MappingBehavior::Apdm),
        "-" => NatFinding::Unknown,
        _ => return Err("unknown mapping".into()),
    };
    let allocation = match allocation.split_once(':') {
        None if allocation == "preserve" => NatFinding::Observed(PortAllocation::Preserve),
        None if allocation == "random" => NatFinding::Observed(PortAllocation::FullRandom),
        None if allocation == "-" => NatFinding::Unknown,
        Some(("step", delta)) => NatFinding::Observed(PortAllocation::Sequential {
            delta: delta.parse()?,
        }),
        Some(("blocks", list)) => {
            let mut blocks = Vec::new();
            for block in list.split(',') {
                let (low, high) = block.split_once('-').ok_or("malformed port block")?;
                blocks.push(low.parse()?..=high.parse()?);
            }
            NatFinding::Observed(PortAllocation::BlockRandom { blocks })
        }
        _ => return Err("unknown allocation".into()),
    };
    Ok(ExternalPorts {
        observed: observed.parse()?,
        mapping,
        allocation,
    })
}
