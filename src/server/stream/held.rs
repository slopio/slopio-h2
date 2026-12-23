use std::cell::Cell;
use std::rc::Rc;

/// What one stream holds of its connection's
/// [`max_buffered_bytes`](crate::server::Limits::max_buffered_bytes). Given
/// back on drop, so no way for a stream to end can leave the total too high.
pub struct Held {
    connection: Rc<Cell<usize>>,
    stream: Cell<usize>,
}

impl Held {
    pub fn new(connection: Rc<Cell<usize>>) -> Self {
        Self {
            connection,
            stream: Cell::new(0),
        }
    }

    pub fn set(&self, bytes: usize) {
        let before = self.stream.replace(bytes);
        // Cannot underflow: the total is the sum of what every stream set.
        self.connection.set(self.connection.get() - before + bytes);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.set(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_total_is_what_the_streams_alive_hold() {
        let total = Rc::new(Cell::new(0));
        let (a, b) = (Held::new(Rc::clone(&total)), Held::new(Rc::clone(&total)));
        a.set(10);
        b.set(5);
        assert_eq!(total.get(), 15);
        a.set(3);
        assert_eq!(total.get(), 8);
        drop(b);
        assert_eq!(total.get(), 3);
        drop(a);
        assert_eq!(total.get(), 0);
    }
}
