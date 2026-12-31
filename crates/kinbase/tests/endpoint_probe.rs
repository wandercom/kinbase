use std::io::Read;
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn public_probe_connects_and_closes_without_sending_application_data() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    kinbase::http::probe_connect("127.0.0.1", port).unwrap();

    // A successful return alone could hide a skipped connection or a wrong port.
    let (mut stream, _) = listener.accept().expect("probe must reach this listener");
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0, "expected EOF before data");
}
