// Line-oriented driver for Botan's internal LMS layer, which takes (I, SEED) directly.
//   keygen lmstype otstype I SEED          -> "pk <hex>"
//   sign   lmstype otstype I SEED q msg    -> "sig <hex>"   (msg "-" is empty; Botan derives C)
//   verify pk msg sig                      -> "1" or "0"    (parse errors count as 0)
#include <botan/hex.h>
#include <botan/internal/lm_ots.h>
#include <botan/internal/lms.h>
#include <botan/internal/buffer_slicer.h>
#include <iostream>
#include <sstream>

using namespace Botan;

static std::vector<uint8_t> unhex(const std::string& s) {
   return s == "-" ? std::vector<uint8_t>() : hex_decode(s);
}

int main() {
   std::string line;
   while(std::getline(std::cin, line)) {
      std::istringstream in(line);
      std::string cmd;
      in >> cmd;
      if(cmd == "verify") {
         std::string pk_h, msg_h, sig_h;
         in >> pk_h >> msg_h >> sig_h;
         bool ok = false;
         try {
            auto pk_b = unhex(pk_h), sig_b = unhex(sig_h);
            BufferSlicer ps(pk_b);
            auto pk = LMS_PublicKey::from_bytes_or_throw(ps);
            BufferSlicer ss(sig_b);
            auto sig = LMS_Signature::from_bytes_or_throw(ss);
            ok = ps.empty() && ss.empty() && pk.verify_signature(LMS_Message(unhex(msg_h)), sig);
         } catch(const std::exception&) {
            ok = false;
         }
         std::cout << (ok ? 1 : 0) << std::endl;
         continue;
      }
      uint32_t lt = 0, ot = 0;
      std::string I_h, seed_h;
      in >> lt >> ot >> I_h >> seed_h;
      auto lp = LMS_Params::create_or_throw(static_cast<LMS_Algorithm_Type>(lt));
      auto op = LMOTS_Params::create_or_throw(static_cast<LMOTS_Algorithm_Type>(ot));
      auto seed_v = unhex(seed_h);
      LMS_PrivateKey sk(lp, op, LMS_Identifier(unhex(I_h)), LMS_Seed(seed_v.begin(), seed_v.end()));
      if(cmd == "keygen") {
         std::cout << "pk " << hex_encode(LMS_PublicKey(sk).to_bytes(), false) << std::endl;
      } else {
         uint32_t q = 0;
         std::string msg_h;
         in >> q >> msg_h;
         LMS_Signature_Bytes sig(LMS_Signature::size(lp, op));
         sk.sign_and_get_pk(sig, LMS_Tree_Node_Idx(q), LMS_Message(unhex(msg_h)));
         std::cout << "sig " << hex_encode(sig.get(), false) << std::endl;
      }
   }
   return 0;
}
