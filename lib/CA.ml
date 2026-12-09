let msgf fmt = Fmt.kstr (fun msg -> `Msg msg) fmt
let _365d = Ptime.Span.v (365, 0L)
let _30d = Ptime.Span.v (30, 0L)
let _10s = Ptime.Span.of_int_s 10
let ( let* ) = Result.bind

let derive ~salt ~count password =
  Pbkdf.pbkdf2 ~prf:`SHA256 ~password ~salt ~count ~dk_len:32l

let p256_of_seed seed =
  let g = Mirage_crypto_rng.(create ~seed (module Fortuna)) in
  let priv, _ = Mirage_crypto_ec.P256.Dsa.generate ~g () in
  `P256 priv

let dn cn =
  let open X509.Distinguished_name in
  [
    Relative_distinguished_name.singleton (O (Organization_name.v "Annuaire"))
  ; Relative_distinguished_name.singleton (CN (Common_name.v cn))
  ]

let leaf_dn domain_name = dn (Domain_name.to_string domain_name)
let ca_dn domain_name = dn (Fmt.str "%a CA" Domain_name.pp domain_name)

type ca = { ca_cert: X509.Certificate.t; ca_key: X509.Private_key.t }

let ca_salt = "annuaire-ca"
let ca_valid_from = Option.get (Ptime.of_date (2000, 1, 1))

let ca_valid_until =
  (* NOTE(dinosaure): 99991231235959Z means "no well-defined expiration"
     See: https://mta.openssl.org/pipermail/openssl-users/2022-December/015757.html *)
  Option.get (Ptime.of_date_time ((9999, 12, 31), ((23, 59, 59), 0)))

let make_ca domain_name ~seed =
  let key = p256_of_seed (derive ~salt:ca_salt ~count:1 seed) in
  let subject = ca_dn domain_name in
  let* csr = X509.Signing_request.create subject key in
  let extensions =
    let open X509 in
    let open X509.Extension in
    let key_id = Public_key.id (Private_key.public key) in
    empty
    |> add Basic_constraints (true, (true, Some 0))
    |> add Key_usage (true, [ `Key_cert_sign ])
    |> add Subject_key_id (false, key_id)
  in
  let* ca_cert =
    X509.Signing_request.sign ~valid_from:ca_valid_from
      ~valid_until:ca_valid_until ~serial:"\x01" ~extensions csr key subject
    |> Result.map_error (msgf "%a" X509.Validation.pp_signature_error)
  in
  Ok { ca_cert; ca_key= key }

let ca_tlsa_of_cert ca_cert =
  let pk = X509.Certificate.public_key ca_cert in
  let data = X509.Public_key.fingerprint ~hash:`SHA256 pk in
  {
    Dns.Tlsa.cert_usage= Dns.Tlsa.Trust_anchor_assertion
  ; selector= Dns.Tlsa.Subject_public_key_info
  ; matching_type= Dns.Tlsa.SHA256
  ; data
  }

let make domain_name ?(hostnames = []) ~ca ~seed ?(lifetime = _365d) () =
  let pk = p256_of_seed seed in
  let now = Mirage_ptime.now () in
  let valid_from = Option.get Ptime.(sub_span now _10s) in
  let* valid_until =
    Ptime.add_span valid_from lifetime
    |> Option.to_result ~none:(msgf "End time out of range")
  in
  let valid_until =
    if Ptime.is_later valid_until ~than:ca_valid_until then ca_valid_until
    else valid_until
  in
  let* csr = X509.Signing_request.create (leaf_dn domain_name) pk in
  let extensions =
    let open X509 in
    let open X509.Extension in
    let key_id = Public_key.id Signing_request.((info csr).public_key) in
    let ca_id = Public_key.id (Private_key.public ca.ca_key) in
    let names = List.map Domain_name.to_string (domain_name :: hostnames) in
    empty
    |> add Subject_alt_name (true, General_name.(singleton DNS names))
    |> add Basic_constraints (true, (false, None))
    |> add Key_usage (true, [ `Digital_signature ])
    |> add Ext_key_usage (true, [ `Server_auth ])
    |> add Subject_key_id (false, key_id)
    |> add Authority_key_id (false, (Some ca_id, General_name.empty, None))
  in
  let* cert =
    X509.Signing_request.sign ~valid_from ~valid_until ~extensions csr ca.ca_key
      (X509.Certificate.subject ca.ca_cert)
    |> Result.map_error (msgf "%a" X509.Validation.pp_signature_error)
  in
  Ok (cert, pk, valid_until)

let tlsa_of_cert cert =
  let pk = X509.Certificate.public_key cert in
  let data = X509.Public_key.fingerprint ~hash:`SHA256 pk in
  {
    Dns.Tlsa.cert_usage= Dns.Tlsa.Domain_issued_certificate
  ; selector= Dns.Tlsa.Subject_public_key_info
  ; matching_type= Dns.Tlsa.SHA256
  ; data
  }

type cfg = {
    domain: [ `host ] Domain_name.t
  ; hostnames: [ `host ] Domain_name.t list
  ; ipaddr: Ipaddr.V4.t
  ; lifetime: Ptime.Span.t
  ; ttl: int32
  ; seed: string
  ; ca: ca
  ; mutable count: int
}

let domain { domain; _ } = domain
let hostnames { hostnames; _ } = hostnames
let ttl { ttl; _ } = ttl
let lifetime { lifetime; _ } = lifetime
let count { count; _ } = count
let ca_certificate { ca; _ } = ca.ca_cert
let ca_tlsa { ca; _ } = ca_tlsa_of_cert ca.ca_cert

let ca ~seed domain =
  let* { ca_cert; _ } = make_ca domain ~seed in
  Ok (ca_cert, ca_tlsa_of_cert ca_cert)

let cfg ?(lifetime = _365d) ?ttl ?(count = 0) ?(hostnames = []) ~seed ipaddr
    domain =
  (* Here, we "cap" our [ttl] to 3600 seconds (one hour) but if the user ask to
     have a lifetime smaller than 1h, we "cap" the ttl to this lifetime. *)
  let ttl =
    let ttl = Option.map Int32.to_int ttl in
    let ttl = Option.map Ptime.Span.of_int_s ttl in
    let ttl = Option.value ~default:(Ptime.Span.of_int_s 3600) ttl in
    if Ptime.Span.compare lifetime ttl < 0 then
      Option.get (Ptime.Span.to_int_s lifetime) |> Int32.of_int
    else 3600l
  in
  let ca =
    match make_ca domain ~seed with
    | Ok ca -> ca
    | Error (`Msg msg) -> invalid_arg msg
  in
  (* [domain] is always the first name of the SAN (and the subject of the leaf
     certificate): [hostnames] only adds names. *)
  let hostnames =
    List.sort_uniq Domain_name.compare hostnames
    |> List.filter (fun h -> not (Domain_name.equal h domain))
  in
  { domain; hostnames; ipaddr; lifetime; ttl; count; seed; ca }

let generate cfg =
  let ( let* ) = Result.bind in
  let lifetime = cfg.lifetime in
  cfg.count <- cfg.count + 1;
  let seed = derive ~salt:"annuaire" ~count:cfg.count cfg.seed in
  let* cert, pk, valid_until =
    make cfg.domain ~hostnames:cfg.hostnames ~ca:cfg.ca ~seed ~lifetime ()
  in
  let tlsa = tlsa_of_cert cert in
  let chain = ([ cert; cfg.ca.ca_cert ], pk) in
  let* cfg = Tls.Config.server ~certificates:(`Single chain) () in
  Ok (cfg, tlsa, valid_until)

let regenerate ~count ~seed:password =
  let seed = derive ~salt:"annuaire" ~count password in
  let pk = X509.Private_key.public (p256_of_seed seed) in
  let data = X509.Public_key.fingerprint ~hash:`SHA256 pk in
  {
    Dns.Tlsa.cert_usage= Dns.Tlsa.Domain_issued_certificate
  ; selector= Dns.Tlsa.Subject_public_key_info
  ; matching_type= Dns.Tlsa.SHA256
  ; data
  }

let zone cfg =
  let domain = Domain_name.raw cfg.domain in
  let soa = Dns.Soa.create domain in
  let ns = Domain_name.Host_set.singleton cfg.domain in
  let a = Ipaddr.V4.Set.singleton cfg.ipaddr in
  let map =
    Dns.Rr_map.empty
    |> Dns.Rr_map.add Dns.Rr_map.Soa soa
    |> Dns.Rr_map.add Dns.Rr_map.Ns (cfg.ttl, ns)
    |> Dns.Rr_map.add Dns.Rr_map.A (cfg.ttl, a)
  in
  Domain_name.Map.singleton domain map

let tlsa_name ?(port = 853) cfg =
  let raw = Domain_name.raw cfg.domain in
  let n = Domain_name.prepend_label_exn raw "_tcp" in
  Domain_name.prepend_label_exn n (Fmt.str "_%d" port)

let gen_name cfg =
  let raw = Domain_name.raw cfg.domain in
  Domain_name.prepend_label_exn raw "_gen"

let with_tlsa_entries ?(port = 853) cfg entries trie =
  let set =
    List.fold_left
      (Fun.flip Dns.Rr_map.Tlsa_set.add)
      Dns.Rr_map.Tlsa_set.empty entries
  in
  let set = Dns.Rr_map.Tlsa_set.add (ca_tlsa cfg) set in
  let name = tlsa_name ~port cfg in
  Dns_trie.replace name Dns.Rr_map.Tlsa (cfg.ttl, set) trie

let with_gen ?counts cfg trie =
  let name = gen_name cfg in
  let counts = Option.value ~default:[ cfg.count ] counts in
  let set =
    List.fold_left
      (fun acc count -> Dns.Rr_map.Txt_set.add (Fmt.str "%d" count) acc)
      Dns.Rr_map.Txt_set.empty counts
  in
  Dns_trie.replace name Dns.Rr_map.Txt (cfg.ttl, set) trie

let zone ?(port = 853) cfg ~tlsa trie =
  Dns_trie.insert_map (zone cfg) trie
  |> with_tlsa_entries ~port cfg [ tlsa ]
  |> with_gen cfg
