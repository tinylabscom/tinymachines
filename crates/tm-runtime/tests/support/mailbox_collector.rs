use super::*;

#[test]
fn collector_requires_an_absolute_existing_datagram_socket() {
    assert_eq!(
        Collector::connect(Path::new("relative-collector"))
            .err()
            .expect("relative route should be refused")
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(Collector::connect(Path::new("/dev/null")).is_err());
}

#[test]
fn connected_datagram_send_refuses_queue_pressure_without_waiting() -> io::Result<()> {
    let (sender, receiver) = UnixDatagram::pair()?;
    sender.set_nonblocking(true)?;
    receiver.set_nonblocking(true)?;
    let collector = Collector(sender);
    let event = DomainEvent::new(ROUTE, b"s", &[0; 1999]).expect("max-size event");
    let frame = event.collector_frame(b"0123456789abcdef0123456789abcdef");
    assert_eq!(collector.send(&frame), DomainResult::Queued);
    // Fill the kernel queue without reading. No retries or user-space buffering.
    assert!((0..256).any(|_| collector.send(&frame) == DomainResult::Unavailable));
    let mut buffer = vec![0; frame.len()];
    assert_eq!(receiver.recv(&mut buffer)?, frame.len());
    assert_eq!(buffer, frame);
    assert_eq!(collector.send(&frame), DomainResult::Queued);
    Ok(())
}
