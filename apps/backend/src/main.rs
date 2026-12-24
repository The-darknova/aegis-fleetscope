fn main() {
    println!(
        "aegis-backend initialized (spiffe domain={}, default role={})",
        aegis_proto::SPIFFE_TRUST_DOMAIN,
        aegis_database::OrgRole::Owner
    );
}
