{% if flag?(:aarch64) && flag?(:linux) %}
  lib LibC
    fun getauxval(type : ULong) : ULong
  end
{% end %}

# Detection of optional CPU instructions.
#
# :nodoc:
module Ciphr::CPU
  # Whether the SHA-256 instructions (ARMv8 SHA2 or x86 SHA-NI) can be used.
  SHA256 = detect_sha256

  # Whether AVX2 can be used (x86-64 only).
  AVX2 = detect_avx2

  # Whether the AES and 64-bit carry-less multiplication instructions (ARMv8 AES
  # and PMULL or x86 AES-NI and PCLMULQDQ) can be used.
  AES_GCM = detect_aes_gcm

  private def self.detect_sha256 : Bool
    {% if flag?(:interpreted) %}
      false # no inline assembly
    {% elsif flag?(:aarch64) && flag?(:darwin) %}
      true # every Apple silicon CPU
    {% elsif flag?(:aarch64) && flag?(:linux) %}
      at_hwcap = 16
      hwcap_sha2 = 1 << 6
      LibC.getauxval(at_hwcap) & hwcap_sha2 != 0
    {% elsif flag?(:x86_64) %}
      return false if cpuid(0)[0] < 7

      # The implementation also needs SSSE3 and SSE4.1.
      ecx = cpuid(1)[2]
      ebx = cpuid(7)[1]
      ecx.bit(9) == 1 && ecx.bit(19) == 1 && ebx.bit(29) == 1
    {% else %}
      false
    {% end %}
  end

  private def self.detect_aes_gcm : Bool
    {% if flag?(:interpreted) %}
      false # no inline assembly
    {% elsif flag?(:aarch64) && flag?(:darwin) %}
      true # every Apple silicon CPU
    {% elsif flag?(:aarch64) && flag?(:linux) %}
      at_hwcap = 16
      hwcap_aes_pmull = 0b11 << 3
      LibC.getauxval(at_hwcap) & hwcap_aes_pmull == hwcap_aes_pmull
    {% elsif flag?(:x86_64) %}
      # PCLMULQDQ, SSSE3 and AES
      ecx = cpuid(1)[2]
      ecx.bit(1) == 1 && ecx.bit(9) == 1 && ecx.bit(25) == 1
    {% else %}
      false
    {% end %}
  end

  private def self.detect_avx2 : Bool
    {% if flag?(:x86_64) && !flag?(:interpreted) %}
      return false if cpuid(0)[0] < 7

      # OSXSAVE and AVX, then whether the OS saves the XMM and YMM registers.
      ecx = cpuid(1)[2]
      return false unless ecx.bit(27) == 1 && ecx.bit(28) == 1
      return false unless xgetbv & 0b110 == 0b110

      cpuid(7)[1].bit(5) == 1
    {% else %}
      false
    {% end %}
  end

  {% if flag?(:x86_64) && !flag?(:interpreted) %}
    # Returns the low half of the extended control register XCR0.
    private def self.xgetbv : UInt32
      eax = 0_u32
      asm("xgetbv" : "={eax}"(eax) : "{ecx}"(0_u32) : "edx" : "volatile")
      eax
    end

    # Returns EAX, EBX and ECX for *leaf*, subleaf 0.
    private def self.cpuid(leaf : UInt32) : {UInt32, UInt32, UInt32}
      eax = ebx = ecx = 0_u32
      # LLVM may reserve RBX, so it is preserved here instead of clobbered.
      asm("movq %rbx, %rsi
           cpuid
           xchgq %rbx, %rsi"
              : "={eax}"(eax), "={esi}"(ebx), "={ecx}"(ecx)
              : "{eax}"(leaf), "{ecx}"(0_u32)
              : "edx"
              : "volatile")
      {eax, ebx, ecx}
    end
  {% end %}
end
