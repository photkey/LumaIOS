pub mod custom;
pub mod endpoint;

pub use custom::{
    LUMALAN0_TRANSPORT_ID, LUMAUDP2_FWD_HDR_LEN, LUMAUDP2_MAGIC, LUMAUDP2_MSG_FWD_DATA,
    LUMAUDP2_MSG_REBIND, LUMAUDP2_MSG_REG_ACK, LUMAUDP2_MSG_REG_CHALLENGE, LUMAUDP2_MSG_REG_REQ,
    LUMAUDP2_REBIND_LEN, LUMAUDP2_REG_ACK_LEN, LUMAUDP2_REG_CHALLENGE_LEN, LUMAUDP2_REG_REQ_LEN,
    LUMAUDP2_TRANSPORT_ID, LUMAUDP2_WAKE_KNOCK_LEN, LUMAUDP2_WAKE_KNOCK_MAGIC, LumaPathSelector,
    LumaUdp2RegReq, LumaUdpRelayTransport, canonical_socket_addr, compute_lumaudp2_token_proof,
    compute_lumaudp2_token_proof_with_key, decode_lumaudp2_addr, decode_lumaudp2_rebind,
    decode_lumaudp2_rebind_with_key, decode_lumaudp2_reg_ack, decode_lumaudp2_reg_ack_with_key,
    decode_lumaudp2_reg_challenge, decode_lumaudp2_reg_challenge_with_key, decode_lumaudp2_reg_req,
    decode_lumaudp2_reg_req_with_key, decode_lumaudp2_wake_knock,
    decode_lumaudp2_wake_knock_with_key, derive_lumaudp2_token_key, disable_windows_udp_connreset,
    encode_lumaudp2_addr, encode_lumaudp2_rebind, encode_lumaudp2_rebind_with_key,
    encode_lumaudp2_reg_ack, encode_lumaudp2_reg_ack_with_key, encode_lumaudp2_reg_challenge,
    encode_lumaudp2_reg_challenge_with_key, encode_lumaudp2_reg_req, encode_lumaudp2_wake_knock,
    encode_lumaudp2_wake_knock_with_key, parse_lumaudp2_reg_req_prefix, peer_short_id,
    send_target_addr, verify_lumaudp2_reg_req_sig,
};
#[cfg(not(target_os = "ios"))]
pub use custom::{
    LumaLanTransport, current_lan_network_handle, decode_lumalan0_addr, encode_lumalan0_addr,
    set_lan_network_handle,
};
#[cfg(any(test, feature = "test-utils"))]
pub use custom::{
    SIM_TRANSPORT_ID, SimImpairedNetwork, SimImpairedTransport, SimImpairmentConfig,
    encode_sim_addr,
};
#[cfg(feature = "host")]
pub use custom::RelayUdpBatchIo;
pub use endpoint::{
    EndpointBindOptions, MdnsHandle, apply_endpoint_relay_map, bind_client_endpoint_with_opts,
    bind_endpoint_with_opts, build_quic_transport_config, filter_candidate_addrs,
    inspect_connection_path, is_filtered_candidate_ip, resolve_relay_map,
};
#[cfg(any(feature = "host", feature = "mobile-core"))]
pub(crate) use endpoint::{collect_conn_ip_addrs, resolve_socket_addr_async};
#[cfg(all(feature = "mobile-core", not(target_os = "ios")))]
pub(crate) use endpoint::is_lan_ip_with_local_prefixes;
