.PHONY: check fmt clippy test test-e2e package guest

check: fmt clippy test package

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --locked --all-targets -- -D warnings

test:
	cargo test --locked --lib --bins

test-e2e:
	cargo test --locked --release --test e2e -- --nocapture --test-threads=1

package:
	cargo package --locked --list --allow-dirty

guest:
	$(MAKE) -C guest
