.PHONY: check fmt clippy test test-e2e package guest

check: fmt clippy test package

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test --lib --bins

test-e2e:
	cargo test --release --test e2e -- --nocapture --test-threads=1

package:
	cargo package --list --allow-dirty

guest:
	$(MAKE) -C guest
