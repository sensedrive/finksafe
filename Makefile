.PHONY: build test test-plugins e2e e2e-local app install release notarization-setup ios ios-setup testflight register sandbox linux linux-smoke linux-install-test clean

COMPOSE = docker compose -f docker/compose.yml $(if $(wildcard .env),--env-file .env,)

build:
	scripts/build-app.sh

test:
	swift test

test-plugins:
	swift build --product finksafe-plugin-test
	.build/debug/finksafe-plugin-test plugins

node_modules: package.json
	npm install --no-audit --no-fund
	@touch node_modules

e2e: build node_modules
	node Tests/e2e/run.mjs

e2e-local: build node_modules
	node Tests/e2e/run.mjs --no-container

app: build
	open build/Finksafe.app

register:
	scripts/register-claude.sh

sandbox:
	mkdir -p sandbox-workspace
	$(COMPOSE) up -d gateway
	$(COMPOSE) run --rm agent

install: build
	-osascript -e 'quit app "Finksafe"'
	ditto build/Finksafe.app /Applications/Finksafe.app
	-ln -sf /Applications/Finksafe.app/Contents/MacOS/finksafe-cli "$$(brew --prefix 2>/dev/null || echo /usr/local)/bin/finksafe-cli"
	open /Applications/Finksafe.app

# make release VERSION=0.3.0 NOTES="…"
release:
	scripts/release.sh $(VERSION) "$(NOTES)"

notarization-setup:
	scripts/setup-notarization.sh

ios:
	cd ios && xcodegen generate --quiet && xcodebuild -quiet -project Finksafe.xcodeproj -scheme Finksafe \
	  -destination 'generic/platform=iOS Simulator' -derivedDataPath build CODE_SIGNING_ALLOWED=NO build

ios-setup:
	scripts/setup-ios.sh

testflight:
	scripts/ios-testflight.sh

# Linux (docs/adr/0005), all in Docker: build + tests, binaries in build/linux/<arch>/
linux:
	scripts/linux-build.sh

linux-smoke:
	scripts/linux-smoke.sh

linux-install-test:
	scripts/linux-install-test.sh

clean:
	rm -rf .build build node_modules
