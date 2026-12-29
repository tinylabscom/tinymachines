# tm-telemetry

Opt-in host tracing and operation correlation. The executable installs the
subscriber; workload libraries do not. `RUST_LOG` enables local tracing. With
the `otlp` feature, `OTEL_EXPORTER_OTLP_ENDPOINT` independently enables bounded
OTLP/HTTP export over system `curl`. Telemetry is not durable audit evidence.

From the workspace root, run `just test` for local tracing scenarios and
`just test-otlp` for the loopback exporter witness.
