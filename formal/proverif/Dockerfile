# Reproducible ProVerif toolchain (ProVerif from the official opam repository)
FROM ocaml/opam:debian-12-ocaml-4.14
RUN opam update -q && opam install -y proverif.2.05 && opam clean -a -c -s
ENTRYPOINT ["opam", "exec", "--", "proverif"]
