# Evaluation image. Build from the repo root:
#   docker build -f eval/Dockerfile -t turncoat-eval .
# Run only through eval/run.sh, which applies the isolation flags (see eval/README.md).

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p turncoat-cli

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 git ca-certificates 7zip \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/turncoat /usr/local/bin/turncoat
COPY eval/harness.py eval/harness_pypi.py eval/harness_intent.py eval/harness_arrivals.py eval/harness_skills_intent.py /opt/eval/
COPY eval/benign-crates-300.txt eval/benign-crates-bins.txt /opt/eval/
# Never run as root; /data is the only writable place in the fetch phase.
RUN useradd --create-home --uid 10001 eval && mkdir /data /out && chown eval /data /out
USER eval
ENV TURNCOAT_CACHE=/data/cache
ENTRYPOINT ["python3", "/opt/eval/harness.py"]
