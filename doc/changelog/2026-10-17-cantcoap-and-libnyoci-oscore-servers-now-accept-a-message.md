- **cantcoap and libnyoci OSCORE servers now accept a message split with
  outer Block1.** libcoap's client fragments a large protected request on
  the wire rather than inside OSCORE, which RFC 8613 Section 4.1.3.4.2
  allows. The other two servers tried to verify the first fragment on its
  own and failed: cantcoap dropped it, and libnyoci answered 5.00. Both now
  reassemble the outer blocks first and verify the whole message.
