"""Verify deferred deliveries with real offline-mode players on isolated Paper or Folia."""

import argparse
import concurrent.futures
from contextlib import closing
import csv
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import pathlib
import queue
import re
import secrets
import shutil
import subprocess
import threading
import time
import zipfile

from run_smoke import free_port


def wait_for(predicate, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise TimeoutError("Expected state or server output did not arrive")


class Process:
    def __init__(self, command, directory, env=None):
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self.proc = subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                                     creationflags=flags)
        self.lines = []
        threading.Thread(target=self.consume, daemon=True).start()

    def consume(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip())

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def wait_line(self, text, start=0, timeout=30):
        return wait_for(lambda: next((line for line in self.lines[start:] if text in line), None), timeout)

    def close(self, command=None):
        if self.proc.poll() is not None:
            return
        try:
            if command:
                self.send(command)
            else:
                self.proc.stdin.close()
            self.proc.wait(timeout=90)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait(timeout=10)


class Smoke:
    def __init__(self, args):
        self.args = args
        self.directory = args.directory.absolute()
        self.game_port, self.api_port = free_port(), free_port()
        self.secret = secrets.token_hex(32)
        self.paper = None
        self.players = None
        self.boots = 0

    def prepare(self):
        if self.directory.exists() and any(self.directory.iterdir()):
            raise ValueError("Use a new empty directory")
        eula = self.args.eula_from.read_text(encoding="utf-8")
        if not re.search(r"^\s*eula\s*=\s*true\s*$", eula, re.MULTILINE):
            raise ValueError("Supply an existing eula.txt containing eula=true")
        self.directory.mkdir(parents=True, exist_ok=True)
        data = self.directory / "plugins/WebConnector"
        data.mkdir(parents=True)
        shutil.copy2(self.args.paper, self.directory / "paper.jar")
        if self.args.cached_vanilla:
            cache = self.directory / "cache"
            cache.mkdir()
            shutil.copy2(self.args.cached_vanilla, cache / self.args.cached_vanilla.name)
        shutil.copy2(self.args.plugin, self.directory / "plugins/WebConnector.jar")
        if self.args.folia:
            shutil.copy2(self.args.example, self.directory / "plugins/WebConnectorExample.jar")
            (self.directory / "config").mkdir()
            (self.directory / "config/paper-global.yml").write_text("threaded-regions:\n  threads: 2\n", encoding="utf-8")
        shutil.copy2(self.args.eula_from, self.directory / "eula.txt")
        (self.directory / "server.properties").write_text(
            f"server-ip=127.0.0.1\nserver-port={self.game_port}\nonline-mode=false\n"
            "view-distance=2\nsimulation-distance=2\nenable-query=false\nenable-rcon=false\n"
            "level-name=deferred-world\nlevel-type=minecraft:flat\nspawn-protection=0\nmax-players=30\ndifficulty=peaceful\n",
            encoding="utf-8")
        with zipfile.ZipFile(self.args.plugin) as jar:
            config = jar.read("config.yml").decode("utf-8")
        config = config.replace('port: 25575', f'port: {self.api_port}').replace('shared-secret: ""', f'shared-secret: "{self.secret}"')
        actions = 'ping, grant-reward, example.echo, example.reward, example.inventory, example.move' if self.args.folia else 'ping, grant-reward'
        config = config.replace('id: "lobby-01"', 'id: "deferred-smoke"').replace('shared-secret-actions: [ping]', f'shared-secret-actions: [{actions}]')
        config = config.replace('  action-queue: 128', '  action-queue: 128\n  http: {enabled: false}')
        config = config.replace('max-records: 10000', f'max-records: {max(10000, self.args.load_count + 20)}')
        config = config.replace('description: "Grant diamonds after the player joins"\n    enabled: false',
                                'description: "Grant diamonds after the player joins"\n    enabled: true')
        (data / "config.yml").write_text(config, encoding="utf-8")

    def launch(self):
        self.boots += 1
        self.paper = Process([self.args.java, "-Xms512M", "-Xmx1500M", "-XX:ActiveProcessorCount=4", "-jar", "paper.jar", "--nogui"], self.directory)
        self.paper.wait_line("Done (", timeout=210)
        def ready():
            try:
                return self.request("server")[0] == 200
            except (OSError, http.client.HTTPException):
                return False
        wait_for(ready, 210)
        assert self.request("server")[1]["server_id"] == "deferred-smoke"

    def stop(self):
        if self.players:
            self.players.close()
            (self.directory / "players.log").write_text("\n".join(self.players.lines), encoding="utf-8")
            self.players = None
        if self.paper:
            self.paper.close("stop")
            path = self.directory / f"paper-run-{self.boots}.log"
            path.write_text("\n".join(self.paper.lines).replace(self.secret, "[redacted]"), encoding="utf-8")
            self.paper = None

    def request(self, route, payload=None, key=None, method=None, connection=None):
        client = connection or http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=10)
        headers = {"X-Shared-Secret": self.secret, "Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = key
        try:
            client.request(method or ("POST" if payload is not None else "GET"), "/api/" + route,
                           None if payload is None else json.dumps(payload), headers)
            response = client.getresponse()
            return response.status, json.loads(response.read())
        finally:
            if connection is None:
                client.close()

    def grant(self, name, amount, key, connection=None):
        action = "example.reward" if self.args.folia else "grant-reward"
        return self.request(action, {"player": name, "amount": amount}, key, connection=connection)

    def until_completed(self, operation):
        def result():
            status, body = self.request("operations/" + operation)
            assert status == 200, body
            data = body["operation"]
            if data["state"] in ("FAILED", "CANCELLED", "EXPIRED"):
                raise AssertionError(data)
            return data if data["state"] == "COMPLETED" else None
        return wait_for(result, 90)

    def probe_players(self):
        env = os.environ.copy()
        env["NODE_PATH"] = str(self.args.node_modules.resolve())
        script = pathlib.Path(__file__).with_name("player_probe.cjs").resolve()
        self.players = Process([self.args.node, str(script), str(self.game_port), self.args.version], self.directory, env)

    def player_command(self, command, name):
        self.players.send(json.dumps({"command": command, "name": name}))

    def inventory(self, name, count):
        if self.args.folia:
            def matches():
                status, response = self.request("example.inventory", {"player": name})
                assert status in (200, 202), response
                return self.until_completed(response["operation_id"])["result"]["message"] == str(count)
            wait_for(matches)
            return
        start = len(self.paper.lines)
        self.paper.send(f"data get entity {name} Inventory")
        line = re.sub(r"\x1b\[[0-9;]*m", "", self.paper.wait_line("has the following entity data", start))
        assert 'id: "minecraft:diamond"' in line and re.search(rf"\bcount: {count}\b", line), line

    def workflow(self):
        self.launch()
        if self.args.folia:
            status, response = self.request("example.echo", {"player": "ProbeSteve"}, "global-echo")
            assert status == 200 and response["result"]["message"] == "Echo ProbeSteve (#1)", response
        status, initial = self.grant("probestEVE", 3, "first-join")
        assert status == 202 and initial["state"] == "WAITING_FIRST_JOIN", initial
        first = initial["operation_id"]
        _, cancel = self.grant("ProbeCancel", 2, "cancelled")
        code, result = self.request("operations/" + cancel["operation_id"] + "/cancel", method="POST")
        assert code == 200 and result["operation"]["state"] == "CANCELLED"
        self.stop()
        self.launch()
        assert self.grant("probestEVE", 3, "first-join")[1]["operation_id"] == first
        self.probe_players()
        self.player_command("join", "ProbeSteve")
        self.paper.wait_line("ProbeSteve joined the game")
        assert self.until_completed(first)["result"]["confirmation"] == ("verified_handler" if self.args.folia else "command_dispatch")
        self.inventory("ProbeSteve", 3)
        self.player_command("quit", "ProbeSteve")
        self.paper.wait_line("ProbeSteve left the game")
        code, returning = self.grant("ProbeSteve", 5, "returning")
        assert code == 202 and returning["state"] == "WAITING_PLAYER", returning
        self.stop()
        self.launch()
        assert self.grant("ProbeSteve", 5, "returning")[1]["operation_id"] == returning["operation_id"]
        code, history = self.grant("ProbeSteve", 1, "history-after-restart")
        assert code == 202 and history["state"] == "WAITING_PLAYER", history
        assert self.request("operations/" + history["operation_id"] + "/cancel", method="POST")[0] == 200
        self.probe_players()
        self.player_command("join", "ProbeSteve")
        self.paper.wait_line("ProbeSteve joined the game")
        self.until_completed(returning["operation_id"])
        self.inventory("ProbeSteve", 8)
        code, replay = self.grant("probestEVE", 3, "first-join")
        assert code == 200 and replay["operation_id"] == first and replay["replayed"]
        self.inventory("ProbeSteve", 8)
        code, online = self.grant("ProbeSteve", 1, "online")
        assert code in (200, 202) and online.get("state") not in ("WAITING_PLAYER", "WAITING_FIRST_JOIN"), online
        self.until_completed(online["operation_id"])
        self.inventory("ProbeSteve", 9)
        self.reload_rules()
        if self.args.folia:
            self.folia_regions()

    def folia_regions(self):
        status, response = self.request("grant-reward", {"player": "ProbeSteve", "amount": 1}, "global-console-give")
        assert status in (200, 202), response
        assert self.until_completed(response["operation_id"])["result"]["confirmation"] == "command_dispatch"
        self.inventory("ProbeSteve", 10)
        self.check_join_event("ProbeAlex")
        status, move = self.request("example.move", {"player": "ProbeAlex", "x": 2048})
        assert status in (200, 202), move
        self.until_completed(move["operation_id"])
        start = len(self.paper.lines)
        for name in ("ProbeAlex", "ProbeSteve"):
            self.player_command("quit", name)
        for name in ("ProbeAlex", "ProbeSteve"):
            self.paper.wait_line(f"{name} left the game", start)

        def enqueue(index):
            name = "ProbeAlex" if index % 2 == 0 else "ProbeSteve"
            status, response = self.grant(name, 2, f"region-{name}")
            assert status == 202 and response["state"] == "WAITING_PLAYER", response
            return name, response["operation_id"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(enqueue, range(16)))
        assert len(set(replies)) == 2, replies
        start = len(self.paper.lines)
        for name, operation in set(replies):
            self.player_command("join", name)
        for name, operation in set(replies):
            self.paper.wait_line(f"{name} joined the game", start, timeout=90)
            self.until_completed(operation)
        self.inventory("ProbeAlex", 2)
        self.inventory("ProbeSteve", 12)

    def check_join_event(self, name):
        received = queue.Queue()
        secret = secrets.token_hex(32)

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                timestamp = self.headers["X-WebConnector-Timestamp"]
                signature = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
                accepted = hmac.compare_digest(signature, self.headers["X-WebConnector-Signature"])
                if accepted:
                    received.put(json.loads(raw))
                self.send_response(204 if accepted else 401)
                self.end_headers()

            def log_message(self, *_):
                pass

        config = self.directory / "plugins/WebConnector/config.yml"
        original = config.read_text(encoding="utf-8")
        with HTTPServer(("127.0.0.1", 0), Receiver) as receiver:
            thread = threading.Thread(target=receiver.serve_forever, daemon=True)
            thread.start()
            try:
                configured = original.replace("event-dispatch:\n  enabled: false", "event-dispatch:\n  enabled: true")
                configured = configured.replace('base-url: "http://127.0.0.1:3000/webhook"', f'base-url: "http://127.0.0.1:{receiver.server_port}/webhook"')
                configured = configured.replace('signing-secret: ""', f'signing-secret: "{secret}"')
                self.reload_configuration(configured)
                self.player_command("join", name)
                self.paper.wait_line(f"{name} joined the game", timeout=90)
                event = received.get(timeout=20)
                assert event["type"] == "player.join" and event["data"]["player"] == name, event
                assert event["data"]["uuid"] and event["data"]["world"], event
            finally:
                self.reload_configuration(original)
                receiver.shutdown()

    def reload_configuration(self, config, message="HTTP policy and event routes reloaded"):
        (self.directory / "plugins/WebConnector/config.yml").write_text(config, encoding="utf-8")
        start = len(self.paper.lines)
        self.paper.send("webconnector reload")
        self.paper.wait_line(message, start)

    def reload_rules(self):
        file = self.directory / "plugins/WebConnector/config.yml"
        original = file.read_text(encoding="utf-8")

        self.reload_configuration(original.replace("ip-allowlist: []", "ip-allowlist: ['bad-address']"), "Reload rejected")
        assert self.request("server")[0] == 200
        self.reload_configuration(original.replace("ip-allowlist: []", "ip-allowlist: ['203.0.113.1']"))
        assert self.request("server")[0] == 403
        self.reload_configuration(original)
        assert self.request("server")[0] == 200

    def memory_kib(self):
        if os.name == "nt":
            report = subprocess.check_output(["tasklist", "/FI", f"PID eq {self.paper.proc.pid}", "/FO", "CSV", "/NH"], text=True)
            columns = next(csv.reader([report.strip()]))
            return int(re.sub(r"\D", "", columns[-1]))
        report = pathlib.Path(f"/proc/{self.paper.proc.pid}/status").read_text()
        return int(re.search(r"VmRSS:\s+(\d+)", report).group(1))

    def mspt(self):
        log = self.directory / "logs/latest.log"
        start = log.stat().st_size
        self.paper.send("mspt")

        def metric():
            with log.open("rb") as stream:
                stream.seek(start)
                lines = stream.read().decode("utf-8", errors="replace").splitlines()
            return next((line for line in lines if re.search(r"\d+[.,]\d+/\d+[.,]\d+/\d+[.,]\d+", line)), None)

        return wait_for(metric)

    def load(self):
        count = self.args.load_count
        time.sleep(5.5)  # Keep boot and initial spawn out of the five-second MSPT baseline.
        started = time.monotonic()
        before = self.memory_kib()
        baseline_mspt = None if self.args.folia else self.mspt()
        batches = queue.Queue()
        for index in range(count):
            batches.put(index)
        players = 16
        orders_per_player = 8 if self.args.folia else 1
        targets = min(count, players * orders_per_player)
        targeted = [None] * targets

        def worker():
            with closing(http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=20)) as client:
                while True:
                    try:
                        index = batches.get_nowait()
                    except queue.Empty:
                        return
                    player_index = index % players if index < targets else index
                    name = f"Load{player_index:05d}"
                    code, response = self.grant(name, 1, f"load-{index}", client)
                    assert code == 202 and response["state"] == "WAITING_FIRST_JOIN", response
                    if index < targets:
                        targeted[index] = (name, response["operation_id"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker) for _ in range(8)]
            for future in futures:
                future.result()
        seeded_seconds = round(time.monotonic() - started, 2)
        seeded_kib = self.memory_kib()
        expected = {}
        for name, _ in targeted:
            expected[name] = expected.get(name, 0) + 1
        joined_at = time.monotonic()
        for name in expected:
            self.player_command("join", name)
        for _, operation in targeted:
            self.until_completed(operation)
        delivered_seconds = round(time.monotonic() - joined_at, 2)
        if self.args.folia:
            for name, amount in expected.items():
                self.inventory(name, amount)
        loaded_mspt = None if self.args.folia else self.mspt()
        start = len(self.paper.lines)
        self.paper.send("webconnector diagnostics")
        line = self.paper.wait_line("max_join_lookup_nanos=", start)
        lookup = int(re.search(r"max_join_lookup_nanos=(\d+)", line).group(1))
        return {"queued": count, "accepted_in_seconds": seeded_seconds, "players_joined": len(expected), "completed_operations": len(targeted),
                "deliveries_in_seconds": delivered_seconds, "working_set_before_kib": before,
                "working_set_seeded_kib": seeded_kib, "working_set_after_joins_kib": self.memory_kib(), "max_join_lookup_nanos": lookup,
                "mspt_before": baseline_mspt, "mspt_after_joins": loaded_mspt}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paper", type=pathlib.Path, required=True)
    parser.add_argument("--plugin", type=pathlib.Path, required=True)
    parser.add_argument("--folia", action="store_true", help="Test global, entity, and chunk ownership on Folia")
    parser.add_argument("--example", type=pathlib.Path, help="Use the compiled WebConnectorExample JAR for Folia probes")
    parser.add_argument("--cached-vanilla", type=pathlib.Path, help="Optional existing Paperclip cache JAR")
    parser.add_argument("--eula-from", type=pathlib.Path, required=True)
    parser.add_argument("--java", default="java")
    parser.add_argument("--node", default="node")
    parser.add_argument("--node-modules", type=pathlib.Path, required=True)
    parser.add_argument("--version", required=True, help="Minecraft protocol version for the probe clients")
    parser.add_argument("--directory", type=pathlib.Path, required=True)
    parser.add_argument("--load-count", type=int, choices=range(10001), metavar="0..10000", default=0)
    args = parser.parse_args()
    if args.folia and not args.example:
        parser.error("--folia requires --example")
    smoke = Smoke(args)
    smoke.prepare()
    try:
        smoke.workflow()
        report = {"passed": True, "minecraft": args.version,
                  "platform": "folia" if args.folia else "paper",
                  "plugin_sha256": hashlib.sha256((smoke.directory / "plugins/WebConnector.jar").read_bytes()).hexdigest(),
                  "paper_sha256": hashlib.sha256((smoke.directory / "paper.jar").read_bytes()).hexdigest(),
                  "checks": ["first join", "offline return", "history after restart", "online delivery", "restart persistence", "cancellation", "same-key replay", "server ID", "actual inventory", "live IP policy reload"]}
        if args.folia:
            report["example_sha256"] = hashlib.sha256((smoke.directory / "plugins/WebConnectorExample.jar").read_bytes()).hexdigest()
            report["checks"].extend(["global handler", "global console give", "owned player event webhook", "entity-owned inventory", "teleport to another region", "chunk-owned callback", "concurrent HTTP replay and joins"])
        if args.load_count:
            report["load"] = smoke.load()
        (smoke.directory / "deferred-smoke-result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2), flush=True)
    finally:
        smoke.stop()


if __name__ == "__main__":
    main()
