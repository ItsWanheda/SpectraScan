import asyncio
import unittest
from unittest.mock import patch

from modules.async_scanner import AsyncPortScanner


class TestAsyncPortScanner(unittest.TestCase):
    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            AsyncPortScanner("127.0.0.1", ports=[80], timeout=0)

        with self.assertRaises(ValueError):
            AsyncPortScanner("127.0.0.1", ports=[80], concurrency=0)

    def test_invalid_ports_are_rejected(self):
        for invalid in (0, -1, 65536, "abc"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    AsyncPortScanner("127.0.0.1", ports=[invalid])

    def test_empty_ports_are_rejected(self):
        with self.assertRaises(ValueError):
            AsyncPortScanner("127.0.0.1", ports=[])

    def test_integer_settings_are_not_silently_truncated_or_coerced(self):
        for kwargs in (
            {"ports": [80.5]},
            {"ports": ["80"]},
            {"concurrency": 2.5},
            {"concurrency": "2"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    AsyncPortScanner("127.0.0.1", **({"ports": [80]} | kwargs))

    def test_header_input_is_validated(self):
        for user_agent in ("", "SpectraScan\r\nInjected: yes", "x" * 257):
            with self.subTest(user_agent=user_agent):
                with self.assertRaises(ValueError):
                    AsyncPortScanner("127.0.0.1", ports=[80], user_agent=user_agent)
        with self.assertRaises(ValueError):
            AsyncPortScanner("127.0.0.1", ports=[80], check_http="yes")

    def test_concurrency_upper_bound_is_enforced(self):
        with self.assertRaises(ValueError):
            AsyncPortScanner("127.0.0.1", ports=[80], concurrency=513)

    def test_scan_timeout_is_global_and_reported(self):
        async def scenario():
            scanner = AsyncPortScanner(
                "127.0.0.1",
                ports=[80, 81, 82],
                timeout=0.5,
                concurrency=1,
                check_http=False,
                scan_timeout=0.03,
            )

            async def slow_probe(port, semaphore):
                await asyncio.sleep(0.2)
                return {"port": port, "state": "open"}

            with patch.object(scanner, "_probe_tcp", side_effect=slow_probe):
                with self.assertRaises(asyncio.TimeoutError):
                    await scanner.scan_async()

            self.assertEqual(scanner.status, "timed_out")
            self.assertTrue(any(error["category"] == "scan_timeout" for error in scanner.errors))

        asyncio.run(scenario())

    def test_task_cancellation_is_reported(self):
        async def scenario():
            scanner = AsyncPortScanner(
                "127.0.0.1",
                ports=[80, 81],
                timeout=0.5,
                concurrency=1,
                check_http=False,
                scan_timeout=5,
            )

            async def slow_probe(port, semaphore):
                await asyncio.sleep(1)
                return {"port": port, "state": "open"}

            with patch.object(scanner, "_probe_tcp", side_effect=slow_probe):
                task = asyncio.create_task(scanner.scan_async())
                await asyncio.sleep(0.03)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

            self.assertEqual(scanner.status, "cancelled")
            self.assertTrue(any(error["category"] == "scan_cancelled" for error in scanner.errors))

        asyncio.run(scenario())

    def test_scan_timeout_validation(self):
        for timeout in (0, -1, float("nan"), float("inf"), True, "bad", 3601):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    AsyncPortScanner("127.0.0.1", ports=[80], scan_timeout=timeout)

    def test_async_tcp_scan_finds_local_listener(self):
        async def scenario():
            async def handle(reader, writer):
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_server(
                handle,
                "127.0.0.1",
                0,
            )
            port = server.sockets[0].getsockname()[1]

            try:
                scanner = AsyncPortScanner(
                    "127.0.0.1",
                    ports=[port],
                    timeout=0.5,
                    concurrency=10,
                    check_http=False,
                )
                results = await scanner.scan_async()

                self.assertEqual(scanner.resolved_ip, "127.0.0.1")
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["port"], port)
                self.assertEqual(results[0]["state"], "open")
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
