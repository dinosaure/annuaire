let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt
let msgf fmt = Fmt.kstr (fun msg -> `Msg msg) fmt
let guard ~err fn = if fn () then Ok () else Error err
let ( let@ ) finally fn = Fun.protect ~finally fn
let ( let* ) = Result.bind

let run_ca domain seed pem =
  Mirage_crypto_rng_unix.use_default ();
  let* cert, { Dns.Tlsa.data; _ } = CA.ca ~seed domain in
  if pem then Fmt.pr "%s%!" (X509.Certificate.encode_pem cert)
  else Fmt.pr "%s\n%!" (Base64.encode_string data);
  Ok ()

let run_leaf (ipaddr, port) domain seed =
  Mirage_crypto_rng_unix.use_default ();
  Miou_unix.run ~domains:0 @@ fun () ->
  let hed, he = Happy_eyeballs_miou_unix.create () in
  let@ () = fun () -> Happy_eyeballs_miou_unix.kill hed in
  let nameservers = (`Udp, [ `Plaintext (ipaddr, port) ]) in
  let dns = Dns_client_miou_unix.create ~nameservers he in
  let _gen = Domain_name.prepend_label_exn domain "_gen" in
  match Dns_client_miou_unix.get_resource_record dns Dns.Rr_map.Txt _gen with
  | Ok (_ttl, gens) ->
      let gens = Dns.Rr_map.Txt_set.to_list gens in
      let gens = List.filter_map int_of_string_opt gens in
      let gens = List.sort (fun a b -> a - b) gens in
      if List.length gens > 0 then begin
        let count = List.hd gens in
        let { Dns.Tlsa.data; _ } = CA.regenerate ~count ~seed in
        Fmt.pr "%s\n%!" (Base64.encode_string data);
        Ok ()
      end
      else
        error_msgf "No _gen record published by the given DNS resolver %a (%a)"
          Domain_name.pp domain Ipaddr.pp ipaddr
  | Error (`Msg _) as err -> err
  | Error _ ->
      error_msgf "No _gen record published by the given resolver %a (%a)"
        Domain_name.pp domain Ipaddr.pp ipaddr

let run ipaddr domain seed ca pem =
  match (ca, ipaddr) with
  | true, _ -> run_ca domain seed pem
  | false, Some ipaddr -> run_leaf ipaddr domain seed
  | false, None -> error_msgf "IPADDR is required (unless --ca is given)"

open Cmdliner

let domain =
  let local = Domain_name.of_string_exn "local" in
  let is_valid subdomain =
    Domain_name.is_subdomain ~subdomain ~domain:local
    && Domain_name.count_labels subdomain >= 2
  in
  let parser str =
    let* domain_name = Domain_name.of_string str in
    let* domain_name = Domain_name.host domain_name in
    let* () =
      let err =
        msgf "Invalid domain %a: must end with .local (e.g. foo.local)"
          Domain_name.pp domain_name
      in
      guard ~err @@ fun () -> is_valid domain_name
    in
    Ok domain_name
  in
  let pp = Domain_name.pp in
  Arg.conv (parser, pp)

let domain =
  let doc = "Domain name of the DNS resolver." in
  let open Arg in
  required & opt (some domain) None & info [ "domain" ] ~doc ~docv:"DOMAIN"

let seed =
  let parser str = Base64.decode str in
  let pp = Fmt.(using Base64.encode_string string) in
  Arg.conv (parser, pp)

let seed =
  let doc =
    "The seed to generate the private key for our TLS certificate (base64 \
     encoded)."
  in
  let open Arg in
  required & opt (some seed) None & info [ "seed" ] ~doc ~docv:"SEED"

let ipaddr =
  let parser = Ipaddr.with_port_of_string ~default:53 in
  let pp ppf (ipaddr, port) = Fmt.pf ppf "%a:%d" Ipaddr.pp ipaddr port in
  Arg.conv (parser, pp)

let ipaddr =
  let doc = "The IP address of the DNS resolver." in
  let open Arg in
  value & pos 0 (some ipaddr) None & info [] ~doc ~docv:"IPADDR[:PORT]"

let ca =
  let doc =
    "Print the SPKI fingerprint (SHA256, base64) of the stable CA which signs \
     the TLS certificates of the unikernel. Unlike the leaf fingerprint, it \
     does not change when the certificate is renewed and it can be shared \
     publicly (DANE-TA, $(b,2 1 1))."
  in
  Arg.(value & flag & info [ "ca" ] ~doc)

let pem =
  let doc = "With $(b,--ca), print the CA certificate (PEM) instead." in
  Arg.(value & flag & info [ "pem" ] ~doc)

let term =
  let open Term in
  const run $ ipaddr $ domain $ seed $ ca $ pem |> term_result ~usage:false

let cmd =
  let info = Cmd.info "gen" in
  Cmd.v info term

let () = Cmd.(exit @@ eval cmd)
