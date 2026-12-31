- **Boost.Beast HTTP transport — a round-2 ThreadSanitizer pass against the
  now-split test binaries found four more genuine, pre-existing bugs**
  beyond the two [PR #117](https://github.com/bit63-org/kythira/pull/117)'s
  own `tsan` job found against the (then still monolithic)
  `beast_transport_test` binary. Splitting the suite exercised
  connection-lifetime paths — a server stopping mid-keep-alive, a client
  torn down with an in-flight TLS handshake — the monolithic binary's own
  test cases didn't hit the same way. None of the four were
  Folly/Boost/Wangle packaging-mismatch false positives; all four are real:
  - Two of `beast_server_test.cpp`'s test cases joined `io_context` worker
    threads and a stop-thread by hand, in a way that could `std::terminate()`
    via a still-joinable `std::thread` destructor if an exception unwound
    past the join. Replaced with two small RAII helpers,
    `kythira::testing::io_thread_pool`/`joining_thread`
    (`tests/beast_test_thread_pool.hpp`), applied across all four split test
    files — a test-harness fix, not a production one.
  - `plain_beast_connection`/`tls_beast_connection` didn't re-arm
    `boost::beast::basic_stream::expires_after()` for a second, separate
    operation — that call covers one logical operation (or a consecutive
    read-then-write), and a later, separate operation needs its own fresh
    call. `send()`'s write and `server_session::handle_and_write()`/
    `handle_read_error()`'s response write were each running against
    whatever deadline the *previous* operation had armed, reading as an
    instantly-expired timeout once that deadline had passed. Fixed by
    re-arming `expires_after()` immediately before each of those operations.
  - `boost_beast_client`'s destructor could tear down a connection's
    `ssl::context` while a handshake was still in flight on another thread,
    racing `SSL_do_handshake()`'s own `CRYPTO_THREAD_write_lock`/
    `CRYPTO_THREAD_lock_free` calls. `boost_beast_server` already had a
    drain-on-stop pattern for this; added the client-side equivalent — an
    `in_flight_operations` counter guarded by a mutex/condition variable, via
    an RAII `in_flight_guard` held for the duration of `send_rpc`'s
    connection use, with the destructor closing every connection first and
    then waiting for the count to reach zero before destroying any
    `ssl::context`.
  - A ThreadSanitizer-only segfault in `beast_cross_transport_equivalence_test`,
    traced to cpp-httplib's `CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO` compile
    flag: glibc's `getaddrinfo_a()` spins up its own internal worker threads
    outside any `pthread_create()` the application makes, which TSan's
    allocator interceptors didn't handle cleanly. Fixed in the root
    `CMakeLists.txt` — when `KYTHIRA_SANITIZER STREQUAL "thread"`, that one
    compile definition is stripped from `httplib::httplib`'s
    `INTERFACE_COMPILE_DEFINITIONS` before anything links against it.
  - All five `beast-http`-labeled CTest binaries now pass cleanly under
    `-DKYTHIRA_SANITIZER=thread` locally.
