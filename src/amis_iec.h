// SPDX-License-Identifier: MIT
// libamis - OPTIONAL: readout via the service interface per IEC 62056-21 (mode C, data readout only).
//
// Note: The Netz OOe customer interface specification (2021-11-05) only describes the M-Bus protocol and
// limits the answers of the M-Bus slave to E5 (section 2.3.10). It does not cover an IEC 62056-21 readout;
// Netz OOe uses the optical port as its service interface as well (section 4). Use at your own
// responsibility. While a readout runs, the meter sends no M-Bus data (up to about 1 min afterwards, until
// it has found the M-Bus slave again). Nothing is sent until begin() is called. With -DLIBAMIS_NO_IEC this
// part is not compiled.
//
// Sequence (Siemens TD-351x user manual D23-510-1.02, section 5.2):
//   300 Bd 7E1:  -> "/?!" CR LF            <- "/SAT6<identification>" CR LF
//   kIdentOnly:  -> break (SOH B0 ETX BCC), done. Yields manufacturer and identification (manufacturer number).
//   kReadout:    -> ACK "0" Z "0" CR LF (Z = baud rate), then switch to Z baud
//                <- STX "0.0.0(...)" CR LF ... "!" CR LF ETX BCC  (billing data set, line by line)
// Afterwards switch back to 9600 8E1 and reset the M-Bus reader. During the readout the meter sends no
// M-Bus data; it may take up to about 1 min until it sends again (search mode).
//
// The class does NOT touch hardware. It says what to do (send, change baud rate) and gets received
// bytes via push(). Timing via poll(now_ms).
#pragma once

#ifndef LIBAMIS_NO_IEC

#include <stddef.h>
#include <stdint.h>

namespace amis {

// One data line, e.g. 1.8.0(001234.567*kWh) or 1.6.0(01.234*kW)(2611231445)
struct IecLine {
  char obis[20];
  char value[32];
  char unit[8];
  char extra[32];  // content of a second bracket (e.g. timestamp), else empty
};

class IecReader {
 public:
  enum class Mode : uint8_t { kIdentOnly, kReadout };

  enum Action : uint8_t {
    kNone = 0,
    kSend = 1 << 0,       // send tx() (then flush before changing the baud rate!)
    kSetSerial = 1 << 1,  // switch the UART to baud() with 7E1 (AFTER sending tx())
    kLine = 1 << 2,       // line() holds a new data line
    kDone = 1 << 3,       // done -> UART back to 9600 8E1, amis::Reader::reset()
    kFailed = 1 << 4,     // aborted, error() tells why -> also back to 9600 8E1
    kRawLine = 1 << 5,    // raw_line() holds a data line as received (every non-empty line, also "!")
  };

  // kMeterError: the meter answered with an error telegram (ERxxxx), see meter_error()
  // kFormat is no longer reported since 0.3.0 (an overlong line is truncated, see raw_line_truncated())
  enum class Error : uint8_t { kNone, kNoIdent, kTimeout, kBcc, kFormat, kMeterError };

  // Highest wanted data baud rate as IEC code ('0'=300 ... '5'=9600, '6'=19200, '9'=115200). The acknowledgement
  // asks for the meter's own code from its identification if it is not higher than this value, else for this value.
  // The Siemens manual 5.2.1 says the meter only switches if Z equals its own code, but a real TD-3511 (reports
  // '6') also accepted '5' and sent the data at 9600 Bd. Default '0': always 300 Bd (proven, the billing data set
  // then takes about 7 min). A TD-3511 sends the data set in about 26 s with '6' and 33 s with '5'; which rate
  // works depends on the reading head (an ESP8266 AMIS reader head received 9600 but not 19200 from the meter).
  void set_max_baud_char(char z) { max_z_ = z; }
  // Fall back to a lower rate if the reading head cannot receive the fast one (default off). If nothing readable
  // arrives at the fast rate before the first data line (noise, silence, a block check error), the reader ends the
  // session with a break sent at the fast rate (kSend | kSetSerial to 300 Bd), waits set_fallback_pause_ms() and
  // starts over with the request at 300 Bd, now acknowledging with the next lower rate: above 9600 Bd -> 9600 Bd,
  // 9600 Bd and below -> 300 Bd. The total timeout covers all attempts. data_baud_char() tells which rate
  // delivered the data, e.g. to start with it next time. Lines already delivered are never read twice: once a data
  // line has arrived there is no fallback.
  void set_baud_fallback(bool on) { fallback_on_ = on; }
  void set_fallback_pause_ms(uint32_t ms) { fallback_pause_ms_ = ms; }
  // How often the request is sent in total if the meter does not answer (default 4, i.e. at 0, 5, 10 and 15 s).
  // The TD-351x only wakes up its IEC mode with the first received character and answers only after it has given
  // up the M-Bus session (about 10 s), so the request has to be repeated (manual 5.2.12.2).
  void set_request_tries(uint8_t n) { request_tries_ = n ? n : 1; }
  // Pause between two requests without answer (default 5000 ms). A real TD-351x did not answer requests
  // 2 s apart (the 1500..2200 ms of the manual), but does with 5 s like the original firmware.
  void set_request_interval_ms(uint32_t ms) { request_interval_ms_ = ms; }
  // Delay between the identification and our acknowledgement or break (default 700 ms; the manual allows
  // 200..1500 ms, a real TD-351x answered ER0007 to an acknowledgement after 300 ms).
  void set_reply_delay_ms(uint32_t ms) { reply_delay_ms_ = ms; }
  // How often the acknowledgement is sent if the meter answers it with an error telegram or sends no data
  // (default 3), and the time between two acknowledgements (default 7000 ms, like the original firmware).
  // After a switch to a faster baud rate a repetition first returns kSetSerial alone (back to 300 Bd) and is then
  // sent as ACK 0 0 0 at 300 Bd (with set_repeat_fast_ack() and set_baud_fallback() see there).
  void set_ack_tries(uint8_t n) { ack_tries_ = n ? n : 1; }
  // EXPERIMENTAL: repeat a refused acknowledgement with the fast baud rate code too instead of ACK 0 0 0
  // (default off). A real TD-351x always refuses the first acknowledgement, so without this a readout never runs
  // faster than 300 Bd there. If the refusal arrives as a readable error telegram at the fast rate (a real TD-3511
  // sends ER0007 at 19200 Bd), the meter has switched already and the repetition is sent at the fast rate without
  // kSetSerial; otherwise (silence or noise) it is sent at 300 Bd like the first one.
  void set_repeat_fast_ack(bool on) { repeat_fast_ = on; }
  void set_ack_retry_ms(uint32_t ms) { ack_retry_ms_ = ms; }
  // Readout without acknowledgement (manual fig. 5-1): after the identification nothing is sent, the meter sends
  // the data at 300 Bd by itself after its timeout. An error telegram then ends the readout (kMeterError).
  void set_send_ack(bool on) { send_ack_ = on; }
  // Device address for the request ("/?<address>!"), empty = general address. At most 32 characters, only
  // digits, letters and spaces (manual 5.2.8.1); otherwise returns false and keeps the previous address.
  bool set_address(const char *addr);
  // Limit the time from begin() until the data starts (default 120 s). It does not apply while data arrives:
  // then the readout ends if no character comes for 2 s.
  void set_total_timeout_ms(uint32_t ms) { total_timeout_ms_ = ms; }

  // Starts the readout. Returns kSetSerial (switch to 300 Bd 7E1 now); the request "/?!" follows as kSend from
  // the next poll(). Rule for all actions: first send tx(), then switch the baud rate.
  // While a readout runs (active()), begin() changes nothing and returns kNone: check active() first.
  uint8_t begin(Mode mode, uint32_t now_ms);
  // Received byte (the parity bit is ignored)
  uint8_t push(uint8_t byte, uint32_t now_ms);
  // Call regularly (e.g. in loop()): delayed sending, timeouts
  uint8_t poll(uint32_t now_ms);
  // Stops a running readout at once and returns no action: nothing is sent (no break), so the meter may keep
  // sending at the IEC baud rate for a while. The caller has to switch the UART back to 9600 8E1 and call
  // Reader::reset() itself. error() keeps its last value.
  void abort();

  bool active() const { return state_ != State::kIdle; }
  const uint8_t *tx(size_t *len) const {
    *len = tx_len_;
    return tx_;
  }
  uint32_t baud() const { return baud_; }
  // Handle kLine and kRawLine right after the push() call that returned them: the next byte overwrites them
  // (do not OR the actions of several push() calls and read the line afterwards).
  // Lines are provisional until kDone: with STX the block check comes only at the end (kFailed with kBcc means
  // the lines may be corrupt, discard them), and a real TD-351x sends the data without STX, so there is no block
  // check at all (verified() stays false). The parity bit is not checked.
  // line() takes the OBIS code and the first bracket group (value, unit after '*') plus a second group directly
  // after it (extra); further groups are dropped, value and extra are cut to 31 characters, unit to 7 (raw_line()
  // has everything).
  const IecLine &line() const { return line_; }
  // Last data line exactly as received, without CR LF. Only valid right after push() returned kRawLine.
  const char *raw_line() const { return buf_; }
  // After kDone: the data block came with STX and its block check character matched
  bool verified() const { return verified_; }
  // The last raw line was longer than 95 characters and is cut off (it is not reported as kLine). Such a line
  // does not end the readout; truncated_lines() counts them since begin().
  bool raw_line_truncated() const { return raw_truncated_; }
  uint16_t truncated_lines() const { return truncated_lines_; }
  Error error() const { return error_; }

  // Result of the identification, e.g. "SAT" / '6' / "2351102623000045"
  const char *manufacturer() const { return manufacturer_; }
  char baud_char() const { return ident_z_; }
  const char *identification() const { return ident_; }
  // IEC code of the rate the data was acknowledged with ('0' = 300 Bd), 0 before the first acknowledgement.
  // After kDone the rate that delivered the data set.
  char data_baud_char() const { return ack_z_; }
  // How often the readout fell back to a lower rate since begin() (set_baud_fallback())
  uint8_t fallbacks() const { return fallbacks_; }
  // Error code of an error telegram from the meter, e.g. "ER0007" (manual 5.2.11), else empty
  const char *meter_error() const { return meter_error_; }
  // A real TD-3511 carries two numbers (checked against its front plate, 2026-12-12):
  // - manufacturer_number(): the identification, e.g. "3511C01200123456" = Siemens number G23-511-C.01/200-123456 on
  //   the rating plate (also register 0.0.1 of the billing data set). Available after every readout, also kIdentOnly.
  // - inventory_number(): register 0.0.0 of the billing data set, e.g. "000123456" = INV.NR. 000.123.456 of the grid
  //   operator; the legend on the meter calls 0.0.0 "Serialnummer". Only after a billing readout (Mode::kReadout),
  //   else empty. It is also the device address for a request "/?<address>!".
  const char *manufacturer_number() const { return ident_; }
  const char *inventory_number() const { return inventory_number_; }
  // Old names: serial_number() is the identification (manufacturer_number()), device_address() is 0.0.0
  // (inventory_number()). "Serial number" is ambiguous on this meter, so both are deprecated.
  [[deprecated("ambiguous: use manufacturer_number() (identification) or inventory_number() (register 0.0.0)")]]
  const char *serial_number() const { return ident_; }
  [[deprecated("use inventory_number() (register 0.0.0)")]]
  const char *device_address() const { return inventory_number_; }
  // Up to 0.4.1 serial_number() preferred 0.0.0; now it is always the identification, so this is always false.
  [[deprecated("serial_number() is always the identification; use inventory_number() for register 0.0.0")]]
  bool serial_from_data() const { return false; }

  static uint32_t baud_for_char(char z);

 private:
  enum class State : uint8_t { kIdle, kWaitIdent, kSendAck, kWaitStx, kData, kWaitBcc, kBreak };
  uint8_t fail_(Error e);
  uint8_t give_up_(Error e, uint32_t now_ms);
  uint8_t fallback_(uint32_t now_ms);
  bool can_fall_back_() const;
  void start_session_(uint32_t now_ms);
  void set_break_();
  uint8_t finish_ident_(uint32_t now_ms);
  uint8_t handle_data_line_();
  uint8_t end_of_data_(uint32_t now_ms);
  uint8_t data_line_();
  uint8_t ack_due_(uint32_t now_ms);
  uint8_t repeat_ack_(uint32_t now_ms);
  bool can_repeat_ack_() const;
  void set_tx_(const char *s);

  State state_ = State::kIdle;
  Mode mode_ = Mode::kReadout;
  Error error_ = Error::kNone;
  char max_z_ = '0';
  char cur_max_z_ = '0';  // max_z_, lowered by a fallback
  char ack_z_ = 0;        // code of the last acknowledgement
  bool fallback_on_ = false;
  uint8_t fallbacks_ = 0;
  uint32_t fallback_pause_ms_ = 2000;
  uint8_t request_tries_ = 4;
  uint32_t request_interval_ms_ = 5000;
  uint32_t reply_delay_ms_ = 700;
  uint8_t ack_tries_ = 3;
  uint32_t ack_retry_ms_ = 7000;
  uint32_t ack_ms_ = 0;
  uint32_t wait_ms_ = 0;
  bool send_ack_ = true;
  bool repeat_fast_ = false;
  bool no_stx_ = false;     // data block started without STX (no block check)
  bool uart_fast_ = false;  // the caller's UART is at a data baud rate above 300 Bd
  bool stay_fast_ = false;  // repeat the acknowledgement at the fast rate (the meter refused it there)
  bool skip_echo_ = false;  // ignoring an echo of our acknowledgement up to LF
  bool probe_line_ = false;  // first line of a block without STX: only data if it has a "("
  bool err_line_ = false;   // the last line was an error telegram
  bool truncated_ = false;  // the current data line is longer than buf_
  bool raw_truncated_ = false;  // the last raw line was truncated
  bool verified_ = false;       // block check character matched
  uint16_t truncated_lines_ = 0;
  uint16_t lines_in_block_ = 0;  // data lines delivered in the current block
  uint8_t acks_sent_ = 0;
  uint8_t requests_sent_ = 0;
  char meter_error_[9] = {0};
  char address_[33] = {0};
  uint32_t total_timeout_ms_ = 120000;
  uint32_t start_ms_ = 0;
  uint32_t last_rx_ms_ = 0;
  uint32_t state_ms_ = 0;
  uint32_t baud_ = 300;

  uint8_t tx_[40];
  size_t tx_len_ = 0;

  char buf_[96];
  size_t len_ = 0;
  uint8_t bcc_ = 0;

  char manufacturer_[4] = {0};
  char ident_z_ = 0;
  char ident_[33] = {0};
  char inventory_number_[33] = {0};
  IecLine line_;
};

// Short English text for an error. On the ESP8266 the texts live in flash and are copied into one shared
// buffer, so the result is only valid until the next error_str() call (not thread-safe there).
const char *error_str(IecReader::Error e);

}  // namespace amis

#endif  // LIBAMIS_NO_IEC
