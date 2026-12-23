/*
 * Ocelot Runtime CPU Capability Detection, Kernel Vtable Dispatcher & Local Hash Salt CSPRNG
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline compilation flags ONLY (zero SIMD intrinsics, zero .init_array static constructors, zero __cxa_guard).
 */

#include "ocelot_core_internal.hpp"
#if !(defined(__wasm__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__))
#  define OCELOT_HAS_STDLIB_ENV 1
#  include <stdlib.h>
#else
#  define OCELOT_HAS_STDLIB_ENV 0
#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  if defined(_MSC_VER)
#    include <intrin.h>
#  elif defined(__x86_64__) || defined(__i386__)
#    include <cpuid.h>
#  endif
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#  if defined(__APPLE__)
#    include <errno.h>
#    include <sys/sysctl.h>
#  elif defined(__linux__) || defined(__ANDROID__)
#    include <sys/auxv.h>
#    if defined(__has_include)
#      if __has_include(<asm/hwcap.h>)
#        include <asm/hwcap.h>
#      endif
#    endif
#    ifndef AT_HWCAP
#      define AT_HWCAP 16
#    endif
#    ifndef AT_HWCAP2
#      define AT_HWCAP2 26
#    endif
#    ifndef HWCAP_ASIMD
#      define HWCAP_ASIMD (1UL << 1)
#    endif
#    ifndef HWCAP_AES
#      define HWCAP_AES (1UL << 3)
#    endif
#    ifndef HWCAP_PMULL
#      define HWCAP_PMULL (1UL << 4)
#    endif
#    ifndef HWCAP_CRC32
#      define HWCAP_CRC32 (1UL << 7)
#    endif
#    ifndef HWCAP_SHA3
#      define HWCAP_SHA3 (1UL << 17)
#    endif
#    ifndef HWCAP_ASIMDDP
#      define HWCAP_ASIMDDP (1UL << 20)
#    endif
#    ifndef HWCAP2_SVE2
#      define HWCAP2_SVE2 (1UL << 1)
#    endif
#    ifndef HWCAP2_I8MM
#      define HWCAP2_I8MM (1UL << 13)
#    endif
#  endif
#endif

#if !defined(_WIN32) && !defined(__wasm__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__) && \
    (defined(__unix__) || defined(__unix) || defined(__APPLE__))
#  define OCELOT_HAS_POSIX_FORK 1
#  include <errno.h>
#  include <fcntl.h>
#  include <pthread.h>
#  include <time.h>
#  include <unistd.h>
#else
#  define OCELOT_HAS_POSIX_FORK 0
#endif

#if defined(__linux__) && (!defined(__ANDROID__) || (__ANDROID_API__ >= 28))
#  include <sys/random.h>
#elif defined(__wasi__)
#  include <wasi/api.h>
#elif defined(__EMSCRIPTEN__)
#  include <sys/random.h>
#elif defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#endif

#if defined(__wasm__) && defined(OCELOT_WASM_HOST_ENTROPY_FN)
extern "C" int OCELOT_WASM_HOST_ENTROPY_FN(uint8_t* dst, size_t len) noexcept;
#endif

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN

namespace ocelot {

/* Single non-COMDAT .rodata table definitions (> 256 B shared across TUs; 0 .init_array, 0 COMDAT groups) */
static constexpr uint16_t kSchedM_Beta120_ce[256] = {
    58291u, 58102u, 57915u, 57729u, 57544u, 57361u, 57179u, 56998u, 56818u, 56640u, 56463u, 56287u, 56112u, 55938u, 55766u, 55595u,
    55425u, 55256u, 55088u, 54921u, 54756u, 54591u, 54428u, 54265u, 54104u, 53944u, 53785u, 53627u, 53470u, 53313u, 53158u, 53004u,
    52851u, 52699u, 52548u, 52397u, 52248u, 52100u, 51952u, 51806u, 51660u, 51515u, 51371u, 51228u, 51086u, 50945u, 50805u, 50665u,
    50526u, 50389u, 50252u, 50115u, 49980u, 49845u, 49712u, 49578u, 49446u, 49315u, 49184u, 49054u, 48925u, 48796u, 48669u, 48542u,
    48416u, 48290u, 48165u, 48041u, 47918u, 47795u, 47673u, 47552u, 47431u, 47311u, 47192u, 47073u, 46955u, 46838u, 46721u, 46605u,
    46489u, 46375u, 46260u, 46147u, 46034u, 45921u, 45810u, 45699u, 45588u, 45478u, 45369u, 45260u, 45152u, 45044u, 44937u, 44830u,
    44724u, 44619u, 44514u, 44409u, 44306u, 44202u, 44100u, 43997u, 43896u, 43794u, 43694u, 43593u, 43494u, 43395u, 43296u, 43198u,
    43100u, 43003u, 42906u, 42810u, 42714u, 42619u, 42524u, 42429u, 42335u, 42242u, 42149u, 42056u, 41964u, 41873u, 41781u, 41690u,
    41600u, 41510u, 41421u, 41332u, 41243u, 41155u, 41067u, 40979u, 40892u, 40806u, 40719u, 40634u, 40548u, 40463u, 40379u, 40294u,
    40210u, 40127u, 40044u, 39961u, 39879u, 39797u, 39715u, 39634u, 39553u, 39473u, 39393u, 39313u, 39233u, 39154u, 39075u, 38997u,
    38919u, 38841u, 38764u, 38687u, 38610u, 38534u, 38458u, 38382u, 38307u, 38232u, 38157u, 38083u, 38009u, 37935u, 37861u, 37788u,
    37715u, 37643u, 37571u, 37499u, 37427u, 37356u, 37285u, 37214u, 37144u, 37074u, 37004u, 36934u, 36865u, 36796u, 36727u, 36659u,
    36591u, 36523u, 36455u, 36388u, 36321u, 36254u, 36188u, 36122u, 36056u, 35990u, 35925u, 35859u, 35795u, 35730u, 35666u, 35601u,
    35537u, 35474u, 35410u, 35347u, 35284u, 35222u, 35159u, 35097u, 35035u, 34974u, 34912u, 34851u, 34790u, 34729u, 34669u, 34609u,
    34549u, 34489u, 34429u, 34370u, 34311u, 34252u, 34193u, 34135u, 34076u, 34018u, 33961u, 33903u, 33846u, 33789u, 33732u, 33675u,
    33618u, 33562u, 33506u, 33450u, 33394u, 33339u, 33283u, 33228u, 33173u, 33119u, 33064u, 33010u, 32956u, 32902u, 32848u, 32795u
};
static constexpr uint16_t kSchedM_Beta162_ce[256] = {
    50205u, 50085u, 49965u, 49846u, 49728u, 49610u, 49494u, 49378u, 49262u, 49148u, 49034u, 48920u, 48808u, 48696u, 48585u, 48474u,
    48364u, 48255u, 48147u, 48039u, 47931u, 47825u, 47719u, 47613u, 47508u, 47404u, 47300u, 47197u, 47095u, 46993u, 46892u, 46791u,
    46691u, 46591u, 46492u, 46393u, 46296u, 46198u, 46101u, 46005u, 45909u, 45814u, 45719u, 45625u, 45531u, 45438u, 45345u, 45252u,
    45161u, 45069u, 44979u, 44888u, 44798u, 44709u, 44620u, 44531u, 44443u, 44356u, 44269u, 44182u, 44096u, 44010u, 43925u, 43840u,
    43755u, 43671u, 43588u, 43504u, 43422u, 43339u, 43257u, 43176u, 43095u, 43014u, 42933u, 42853u, 42774u, 42695u, 42616u, 42537u,
    42459u, 42381u, 42304u, 42227u, 42151u, 42074u, 41998u, 41923u, 41848u, 41773u, 41699u, 41624u, 41551u, 41477u, 41404u, 41331u,
    41259u, 41187u, 41115u, 41044u, 40973u, 40902u, 40831u, 40761u, 40691u, 40622u, 40553u, 40484u, 40415u, 40347u, 40279u, 40211u,
    40144u, 40077u, 40010u, 39943u, 39877u, 39811u, 39746u, 39680u, 39615u, 39550u, 39486u, 39421u, 39357u, 39294u, 39230u, 39167u,
    39104u, 39042u, 38979u, 38917u, 38855u, 38794u, 38732u, 38671u, 38610u, 38550u, 38489u, 38429u, 38369u, 38310u, 38250u, 38191u,
    38132u, 38074u, 38015u, 37957u, 37899u, 37841u, 37784u, 37727u, 37670u, 37613u, 37556u, 37500u, 37444u, 37388u, 37332u, 37277u,
    37221u, 37166u, 37111u, 37057u, 37002u, 36948u, 36894u, 36840u, 36787u, 36733u, 36680u, 36627u, 36574u, 36522u, 36469u, 36417u,
    36365u, 36313u, 36262u, 36210u, 36159u, 36108u, 36057u, 36007u, 35956u, 35906u, 35856u, 35806u, 35756u, 35707u, 35657u, 35608u,
    35559u, 35510u, 35461u, 35413u, 35365u, 35316u, 35268u, 35221u, 35173u, 35125u, 35078u, 35031u, 34984u, 34937u, 34891u, 34844u,
    34798u, 34752u, 34706u, 34660u, 34614u, 34569u, 34523u, 34478u, 34433u, 34388u, 34343u, 34299u, 34254u, 34210u, 34166u, 34122u,
    34078u, 34034u, 33991u, 33947u, 33904u, 33861u, 33818u, 33775u, 33732u, 33690u, 33647u, 33605u, 33563u, 33521u, 33479u, 33437u,
    33396u, 33354u, 33313u, 33272u, 33231u, 33190u, 33149u, 33108u, 33068u, 33027u, 32987u, 32947u, 32907u, 32867u, 32827u, 32788u
};
static constexpr uint16_t kSchedM_Beta150Est_ce[256] = {
    51948u, 51814u, 51680u, 51547u, 51415u, 51284u, 51154u, 51024u, 50896u, 50768u, 50641u, 50514u, 50389u, 50264u, 50140u, 50017u,
    49894u, 49773u, 49652u, 49532u, 49412u, 49293u, 49175u, 49058u, 48941u, 48825u, 48710u, 48595u, 48481u, 48368u, 48256u, 48144u,
    48032u, 47922u, 47812u, 47702u, 47593u, 47485u, 47378u, 47271u, 47164u, 47059u, 46953u, 46849u, 46745u, 46641u, 46539u, 46436u,
    46335u, 46233u, 46133u, 46033u, 45933u, 45834u, 45736u, 45638u, 45540u, 45443u, 45347u, 45251u, 45156u, 45061u, 44967u, 44873u,
    44779u, 44686u, 44594u, 44502u, 44411u, 44320u, 44229u, 44139u, 44049u, 43960u, 43871u, 43783u, 43695u, 43608u, 43521u, 43435u,
    43348u, 43263u, 43177u, 43093u, 43008u, 42924u, 42841u, 42757u, 42675u, 42592u, 42510u, 42429u, 42348u, 42267u, 42186u, 42106u,
    42027u, 41947u, 41868u, 41790u, 41712u, 41634u, 41556u, 41479u, 41402u, 41326u, 41250u, 41174u, 41099u, 41024u, 40949u, 40875u,
    40801u, 40727u, 40654u, 40581u, 40508u, 40436u, 40364u, 40292u, 40221u, 40150u, 40079u, 40009u, 39939u, 39869u, 39799u, 39730u,
    39661u, 39593u, 39524u, 39456u, 39388u, 39321u, 39254u, 39187u, 39120u, 39054u, 38988u, 38922u, 38857u, 38792u, 38727u, 38662u,
    38598u, 38534u, 38470u, 38406u, 38343u, 38280u, 38217u, 38154u, 38092u, 38030u, 37968u, 37907u, 37845u, 37784u, 37724u, 37663u,
    37603u, 37543u, 37483u, 37423u, 37364u, 37305u, 37246u, 37187u, 37129u, 37071u, 37013u, 36955u, 36897u, 36840u, 36783u, 36726u,
    36670u, 36613u, 36557u, 36501u, 36445u, 36390u, 36334u, 36279u, 36224u, 36170u, 36115u, 36061u, 36007u, 35953u, 35899u, 35845u,
    35792u, 35739u, 35686u, 35633u, 35581u, 35529u, 35476u, 35425u, 35373u, 35321u, 35270u, 35219u, 35168u, 35117u, 35066u, 35016u,
    34965u, 34915u, 34865u, 34816u, 34766u, 34717u, 34668u, 34619u, 34570u, 34521u, 34472u, 34424u, 34376u, 34328u, 34280u, 34232u,
    34185u, 34138u, 34090u, 34043u, 33996u, 33950u, 33903u, 33857u, 33811u, 33765u, 33719u, 33673u, 33627u, 33582u, 33537u, 33491u,
    33446u, 33402u, 33357u, 33312u, 33268u, 33224u, 33180u, 33136u, 33092u, 33048u, 33005u, 32961u, 32918u, 32875u, 32832u, 32789u
};
alignas(64) extern const constinit uint64_t kSchedE_Beta120[64] = {
    0x0000000001000000ULL, 0x0000000001C823E0ULL, 0x00000000032CBFD5ULL, 0x0000000005A8279AULL,
    0x000000000A14517DULL, 0x0000000011F59AC4ULL, 0x0000000020000000ULL, 0x0000000039047C0FULL,
    0x000000006597FA95ULL, 0x00000000B504F334ULL, 0x00000001428A2F99ULL, 0x000000023EB35879ULL,
    0x0000000400000000ULL, 0x00000007208F81D4ULL, 0x0000000CB2FF529FULL, 0x00000016A09E667FULL,
    0x000000285145F31BULL, 0x00000047D66B0F1FULL, 0x0000008000000000ULL, 0x000000E411F03A76ULL,
    0x000001965FEA53D7ULL, 0x000002D413CCCFE7ULL, 0x0000050A28BE635DULL, 0x000008FACD61E3EBULL,
    0x0000100000000000ULL, 0x00001C823E074EC1ULL, 0x000032CBFD4A7ADDULL, 0x00005A827999FCEFULL,
    0x0000A14517CC6B94ULL, 0x00011F59AC3C7D6CULL, 0x0002000000000000ULL, 0x00039047C0E9D825ULL,
    0x0006597FA94F5B8FULL, 0x000B504F333F9DE6ULL, 0x001428A2F98D728BULL, 0x0023EB35878FAD80ULL,
    0x0040000000000000ULL, 0x007208F81D3B04A5ULL, 0x00CB2FF529EB71E4ULL, 0x016A09E667F3BCC9ULL,
    0x0285145F31AE515CULL, 0x047D66B0F1F5AFF6ULL, 0x0800000000000000ULL, 0x0E411F03A76094A3ULL,
    0x1965FEA53D6E3C83ULL, 0x2D413CCCFE779921ULL, 0x50A28BE635CA2B89ULL, 0x8000000000000000ULL,
    0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL,
    0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL,
    0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL,
    0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL
};
alignas(64) extern const constinit uint16_t kSchedM_Beta120[256] = {
    58291u, 58102u, 57915u, 57729u, 57544u, 57361u, 57179u, 56998u, 56818u, 56640u, 56463u, 56287u, 56112u, 55938u, 55766u, 55595u,
    55425u, 55256u, 55088u, 54921u, 54756u, 54591u, 54428u, 54265u, 54104u, 53944u, 53785u, 53627u, 53470u, 53313u, 53158u, 53004u,
    52851u, 52699u, 52548u, 52397u, 52248u, 52100u, 51952u, 51806u, 51660u, 51515u, 51371u, 51228u, 51086u, 50945u, 50805u, 50665u,
    50526u, 50389u, 50252u, 50115u, 49980u, 49845u, 49712u, 49578u, 49446u, 49315u, 49184u, 49054u, 48925u, 48796u, 48669u, 48542u,
    48416u, 48290u, 48165u, 48041u, 47918u, 47795u, 47673u, 47552u, 47431u, 47311u, 47192u, 47073u, 46955u, 46838u, 46721u, 46605u,
    46489u, 46375u, 46260u, 46147u, 46034u, 45921u, 45810u, 45699u, 45588u, 45478u, 45369u, 45260u, 45152u, 45044u, 44937u, 44830u,
    44724u, 44619u, 44514u, 44409u, 44306u, 44202u, 44100u, 43997u, 43896u, 43794u, 43694u, 43593u, 43494u, 43395u, 43296u, 43198u,
    43100u, 43003u, 42906u, 42810u, 42714u, 42619u, 42524u, 42429u, 42335u, 42242u, 42149u, 42056u, 41964u, 41873u, 41781u, 41690u,
    41600u, 41510u, 41421u, 41332u, 41243u, 41155u, 41067u, 40979u, 40892u, 40806u, 40719u, 40634u, 40548u, 40463u, 40379u, 40294u,
    40210u, 40127u, 40044u, 39961u, 39879u, 39797u, 39715u, 39634u, 39553u, 39473u, 39393u, 39313u, 39233u, 39154u, 39075u, 38997u,
    38919u, 38841u, 38764u, 38687u, 38610u, 38534u, 38458u, 38382u, 38307u, 38232u, 38157u, 38083u, 38009u, 37935u, 37861u, 37788u,
    37715u, 37643u, 37571u, 37499u, 37427u, 37356u, 37285u, 37214u, 37144u, 37074u, 37004u, 36934u, 36865u, 36796u, 36727u, 36659u,
    36591u, 36523u, 36455u, 36388u, 36321u, 36254u, 36188u, 36122u, 36056u, 35990u, 35925u, 35859u, 35795u, 35730u, 35666u, 35601u,
    35537u, 35474u, 35410u, 35347u, 35284u, 35222u, 35159u, 35097u, 35035u, 34974u, 34912u, 34851u, 34790u, 34729u, 34669u, 34609u,
    34549u, 34489u, 34429u, 34370u, 34311u, 34252u, 34193u, 34135u, 34076u, 34018u, 33961u, 33903u, 33846u, 33789u, 33732u, 33675u,
    33618u, 33562u, 33506u, 33450u, 33394u, 33339u, 33283u, 33228u, 33173u, 33119u, 33064u, 33010u, 32956u, 32902u, 32848u, 32795u
};

alignas(64) extern const constinit uint64_t kSchedE_Beta162[64] = {
    0x0000000001000000ULL, 0x000000000188B336ULL, 0x00000000025A6553ULL, 0x00000000039C10DBULL,
    0x00000000058980B3ULL, 0x00000000087E6D63ULL, 0x000000000D0789B2ULL, 0x0000000013FCA9DEULL,
    0x000000001EA8E200ULL, 0x000000002F0810A1ULL, 0x000000004825460BULL, 0x000000006EAB9491ULL,
    0x00000000A9C434DAULL, 0x00000001046B4900ULL, 0x000000018F7A95D6ULL, 0x0000000264CB5C94ULL,
    0x00000003AC046178ULL, 0x00000005A1F8C2FBULL, 0x00000008A3F65C42ULL, 0x0000000D411DB606ULL,
    0x0000001454FCD39FULL, 0x0000001F305EDCE2ULL, 0x0000002FD7E6AC08ULL, 0x0000004964174A46ULL,
    0x0000007094A428D3ULL, 0x000000ACB26B1873ULL, 0x00000108EA193E10ULL, 0x000001965FEA53D7ULL,
    0x0000026F5F59C410ULL, 0x000003BC3E64DF75ULL, 0x000005BADCF4301EULL, 0x000008CA25346CD2ULL,
    0x00000D7BB02BDA0DULL, 0x000014AED618D599ULL, 0x00001FBA3274C6BAULL, 0x000030AB5328B228ULL,
    0x00004AA8696AB414ULL, 0x0000728624F47367ULL, 0x0000AFAD9496753FULL, 0x00010D7CC7065144ULL,
    0x00019D63B7F568DDULL, 0x00027A2215C7C953ULL, 0x0003CCC01D34D3A9ULL, 0x0005D42F24A3D2C4ULL,
    0x0008F0FCC86FDD26ULL, 0x000DB7457770BF6BULL, 0x00150A3C6A8FF273ULL, 0x002046671DC862A3ULL,
    0x00318265F1F0ACD4ULL, 0x004BF254BE73090FULL, 0x0074803C41F5977CULL, 0x00B2B5EA8E65C54DULL,
    0x011223AA22297658ULL, 0x01A486856489256FULL, 0x0285145F31AE515CULL, 0x03DD8AC75890A3B4ULL,
    0x05EDF13A6C05B4CBULL, 0x09188001F14A12BCULL, 0x0DF3E21099F659BFULL, 0x156736A365898229ULL,
    0x20D5075B6BB6C90FULL, 0x325D2F28829FF606ULL, 0x4D41F202F10F1E28ULL, 0x76831004BBD132F8ULL
};
alignas(64) extern const constinit uint16_t kSchedM_Beta162[256] = {
    50205u, 50085u, 49965u, 49846u, 49728u, 49610u, 49494u, 49378u, 49262u, 49148u, 49034u, 48920u, 48808u, 48696u, 48585u, 48474u,
    48364u, 48255u, 48147u, 48039u, 47931u, 47825u, 47719u, 47613u, 47508u, 47404u, 47300u, 47197u, 47095u, 46993u, 46892u, 46791u,
    46691u, 46591u, 46492u, 46393u, 46296u, 46198u, 46101u, 46005u, 45909u, 45814u, 45719u, 45625u, 45531u, 45438u, 45345u, 45252u,
    45161u, 45069u, 44979u, 44888u, 44798u, 44709u, 44620u, 44531u, 44443u, 44356u, 44269u, 44182u, 44096u, 44010u, 43925u, 43840u,
    43755u, 43671u, 43588u, 43504u, 43422u, 43339u, 43257u, 43176u, 43095u, 43014u, 42933u, 42853u, 42774u, 42695u, 42616u, 42537u,
    42459u, 42381u, 42304u, 42227u, 42151u, 42074u, 41998u, 41923u, 41848u, 41773u, 41699u, 41624u, 41551u, 41477u, 41404u, 41331u,
    41259u, 41187u, 41115u, 41044u, 40973u, 40902u, 40831u, 40761u, 40691u, 40622u, 40553u, 40484u, 40415u, 40347u, 40279u, 40211u,
    40144u, 40077u, 40010u, 39943u, 39877u, 39811u, 39746u, 39680u, 39615u, 39550u, 39486u, 39421u, 39357u, 39294u, 39230u, 39167u,
    39104u, 39042u, 38979u, 38917u, 38855u, 38794u, 38732u, 38671u, 38610u, 38550u, 38489u, 38429u, 38369u, 38310u, 38250u, 38191u,
    38132u, 38074u, 38015u, 37957u, 37899u, 37841u, 37784u, 37727u, 37670u, 37613u, 37556u, 37500u, 37444u, 37388u, 37332u, 37277u,
    37221u, 37166u, 37111u, 37057u, 37002u, 36948u, 36894u, 36840u, 36787u, 36733u, 36680u, 36627u, 36574u, 36522u, 36469u, 36417u,
    36365u, 36313u, 36262u, 36210u, 36159u, 36108u, 36057u, 36007u, 35956u, 35906u, 35856u, 35806u, 35756u, 35707u, 35657u, 35608u,
    35559u, 35510u, 35461u, 35413u, 35365u, 35316u, 35268u, 35221u, 35173u, 35125u, 35078u, 35031u, 34984u, 34937u, 34891u, 34844u,
    34798u, 34752u, 34706u, 34660u, 34614u, 34569u, 34523u, 34478u, 34433u, 34388u, 34343u, 34299u, 34254u, 34210u, 34166u, 34122u,
    34078u, 34034u, 33991u, 33947u, 33904u, 33861u, 33818u, 33775u, 33732u, 33690u, 33647u, 33605u, 33563u, 33521u, 33479u, 33437u,
    33396u, 33354u, 33313u, 33272u, 33231u, 33190u, 33149u, 33108u, 33068u, 33027u, 32987u, 32947u, 32907u, 32867u, 32827u, 32788u
};

alignas(64) extern const constinit uint64_t kSchedE_Beta150Est[64] = {
    0x0000000001000000ULL, 0x0000000001965FEAULL, 0x000000000285145FULL, 0x0000000004000000ULL,
    0x0000000006597FA9ULL, 0x000000000A14517DULL, 0x0000000010000000ULL, 0x000000001965FEA5ULL,
    0x00000000285145F3ULL, 0x0000000040000000ULL, 0x000000006597FA95ULL, 0x00000000A14517CCULL,
    0x0000000100000000ULL, 0x00000001965FEA54ULL, 0x0000000285145F32ULL, 0x0000000400000000ULL,
    0x00000006597FA94FULL, 0x0000000A14517CC7ULL, 0x0000001000000000ULL, 0x0000001965FEA53DULL,
    0x000000285145F31BULL, 0x0000004000000000ULL, 0x0000006597FA94F6ULL, 0x000000A14517CC6CULL,
    0x0000010000000000ULL, 0x000001965FEA53D7ULL, 0x00000285145F31AEULL, 0x0000040000000000ULL,
    0x000006597FA94F5CULL, 0x00000A14517CC6B9ULL, 0x0000100000000000ULL, 0x00001965FEA53D6EULL,
    0x0000285145F31AE5ULL, 0x0000400000000000ULL, 0x00006597FA94F5B9ULL, 0x0000A14517CC6B94ULL,
    0x0001000000000000ULL, 0x0001965FEA53D6E4ULL, 0x000285145F31AE51ULL, 0x0004000000000000ULL,
    0x0006597FA94F5B8FULL, 0x000A14517CC6B945ULL, 0x0010000000000000ULL, 0x001965FEA53D6E3DULL,
    0x00285145F31AE516ULL, 0x0040000000000000ULL, 0x006597FA94F5B8F2ULL, 0x00A14517CC6B9457ULL,
    0x0100000000000000ULL, 0x01965FEA53D6E3C8ULL, 0x0285145F31AE515CULL, 0x0400000000000000ULL,
    0x06597FA94F5B8F21ULL, 0x0A14517CC6B94571ULL, 0x1000000000000000ULL, 0x1965FEA53D6E3C83ULL,
    0x285145F31AE515C4ULL, 0x4000000000000000ULL, 0x6597FA94F5B8F20BULL, 0x8000000000000000ULL,
    0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL
};
alignas(64) extern const constinit uint16_t kSchedM_Beta150Est[256] = {
    51948u, 51814u, 51680u, 51547u, 51415u, 51284u, 51154u, 51024u, 50896u, 50768u, 50641u, 50514u, 50389u, 50264u, 50140u, 50017u,
    49894u, 49773u, 49652u, 49532u, 49412u, 49293u, 49175u, 49058u, 48941u, 48825u, 48710u, 48595u, 48481u, 48368u, 48256u, 48144u,
    48032u, 47922u, 47812u, 47702u, 47593u, 47485u, 47378u, 47271u, 47164u, 47059u, 46953u, 46849u, 46745u, 46641u, 46539u, 46436u,
    46335u, 46233u, 46133u, 46033u, 45933u, 45834u, 45736u, 45638u, 45540u, 45443u, 45347u, 45251u, 45156u, 45061u, 44967u, 44873u,
    44779u, 44686u, 44594u, 44502u, 44411u, 44320u, 44229u, 44139u, 44049u, 43960u, 43871u, 43783u, 43695u, 43608u, 43521u, 43435u,
    43348u, 43263u, 43177u, 43093u, 43008u, 42924u, 42841u, 42757u, 42675u, 42592u, 42510u, 42429u, 42348u, 42267u, 42186u, 42106u,
    42027u, 41947u, 41868u, 41790u, 41712u, 41634u, 41556u, 41479u, 41402u, 41326u, 41250u, 41174u, 41099u, 41024u, 40949u, 40875u,
    40801u, 40727u, 40654u, 40581u, 40508u, 40436u, 40364u, 40292u, 40221u, 40150u, 40079u, 40009u, 39939u, 39869u, 39799u, 39730u,
    39661u, 39593u, 39524u, 39456u, 39388u, 39321u, 39254u, 39187u, 39120u, 39054u, 38988u, 38922u, 38857u, 38792u, 38727u, 38662u,
    38598u, 38534u, 38470u, 38406u, 38343u, 38280u, 38217u, 38154u, 38092u, 38030u, 37968u, 37907u, 37845u, 37784u, 37724u, 37663u,
    37603u, 37543u, 37483u, 37423u, 37364u, 37305u, 37246u, 37187u, 37129u, 37071u, 37013u, 36955u, 36897u, 36840u, 36783u, 36726u,
    36670u, 36613u, 36557u, 36501u, 36445u, 36390u, 36334u, 36279u, 36224u, 36170u, 36115u, 36061u, 36007u, 35953u, 35899u, 35845u,
    35792u, 35739u, 35686u, 35633u, 35581u, 35529u, 35476u, 35425u, 35373u, 35321u, 35270u, 35219u, 35168u, 35117u, 35066u, 35016u,
    34965u, 34915u, 34865u, 34816u, 34766u, 34717u, 34668u, 34619u, 34570u, 34521u, 34472u, 34424u, 34376u, 34328u, 34280u, 34232u,
    34185u, 34138u, 34090u, 34043u, 33996u, 33950u, 33903u, 33857u, 33811u, 33765u, 33719u, 33673u, 33627u, 33582u, 33537u, 33491u,
    33446u, 33402u, 33357u, 33312u, 33268u, 33224u, 33180u, 33136u, 33092u, 33048u, 33005u, 32961u, 32918u, 32875u, 32832u, 32789u
};



extern const constinit Q24M64Table kSchedM64_Beta150 = make_q24_m64_table(kSchedM_Beta150Est_ce);
extern const constinit Q24M64Table kSchedM64_Beta120 = make_q24_m64_table(kSchedM_Beta120_ce);
extern const constinit Q24M64Table kSchedM64_Beta162 = make_q24_m64_table(kSchedM_Beta162_ce);

static constexpr uint64_t kArtinSchreierH_ce[64] = {
    0x19C9369F278ADC02ULL, 0x84B2B22AB2383EE4ULL, 0x84B2B22AB2383EE6ULL, 0x9D7B84B495B3E3F6ULL,
    0x84B2B22AB2383EE2ULL, 0x37C470B49213F790ULL, 0x9D7B84B495B3E3FEULL, 0x0001000A0105137CULL,
    0x84B2B22AB2383EF2ULL, 0x368E964A8EDCE1FCULL, 0x37C470B49213F7B0ULL, 0x19C9368E278FDF4CULL,
    0x9D7B84B495B3E3BEULL, 0x2E4DA23CBC7D4570ULL, 0x0001000A010513FCULL, 0x84F35772BAC24232ULL,
    0x84B2B22AB2383FF2ULL, 0x37C570BA9314E4FCULL, 0x368E964A8EDCE3FCULL, 0xB377C390213CDB0EULL,
    0x37C470B49213F3B0ULL, 0x85ED5A3AA99C24F2ULL, 0x19C9368E278FD74CULL, 0xAABFF0000780000EULL,
    0x9D7B84B495B3F3BEULL, 0x84B6B3DAB03038F2ULL, 0x2E4DA23CBC7D6570ULL, 0x000511EA03494FFCULL,
    0x0001000A010553FCULL, 0xAE0C0220343C6C0EULL, 0x84F35772BAC2C232ULL, 0x800000008000000EULL,
    0x84B2B22AB2393FF2ULL, 0xB376C29C202BC97EULL, 0x37C570BA9316E4FCULL, 0x9C3062488879E6CEULL,
    0x368E964A8ED8E3FCULL, 0x0041E42C08E47E70ULL, 0xB377C3902134DB0EULL, 0x85B9B108A60F56CEULL,
    0x37C470B49203F3B0ULL, 0x19DD3B6E21F3CB4CULL, 0x85ED5A3AA9BC24F2ULL, 0x198DDF682C428AC0ULL,
    0x19C9368E27CFD74CULL, 0x04B7C68431CA84B0ULL, 0xAABFF0000700000EULL, 0x8040655489FFEFBEULL,
    0x9D7B84B494B3F3BEULL, 0x18C1354E32BFA74CULL, 0x84B6B3DAB23038F2ULL, 0xAAF613CC0F74627EULL,
    0x2E4DA23CB87D6570ULL, 0x3248B3D6B3342A8CULL, 0x000511EA0B494FFCULL, 0xB60813C00E70700EULL,
    0x0001000A110553FCULL, 0x1E0D022A05393FFCULL, 0xAE0C0220143C6C0EULL, 0x0E0C0220143C6C00ULL,
    0x84F35772FAC2C232ULL, 0xC041E55948FBFDCEULL, 0x800000000000000EULL, 0x0000000000000000ULL
};
static constexpr uint64_t kArtinSchreierGfni_ce[8][8] = {
    {0x005DCEC0E8DEDE7EULL, 0xE8FE3717B77E6969ULL, 0xE86980177E5E0049ULL, 0xC93749007E17007EULL, 0x01976997697E0069ULL, 0x001749003737205EULL, 0xC95E20495E5E6937ULL, 0x69207E496920005EULL},
    {0x00915A5AF7F76B57ULL, 0x7EDD2D094D17BE1EULL, 0x7C9C6A2B3731A29AULL, 0x588F3AA2B5A900B7ULL, 0x00CB3C6BB4B5821CULL, 0x80AB9A008F2D8433ULL, 0xF893263A9191BC8FULL, 0x1C26B7381E260091ULL},
    {0x00A9CECE37376737ULL, 0x5D5D630959375E5EULL, 0x50506E6D3F0904E4ULL, 0xEAD7C42413690037ULL, 0x006750673A33045AULL, 0x086D4420F7D3BA8DULL, 0xEA8DBEE489A97AF7ULL, 0x7A9E37C05E9E00A9ULL},
    {0x00E3B9B95F5F1E1BULL, 0x1D592C2A13277D41ULL, 0x1D41342C27274C41ULL, 0x19482544676600C7ULL, 0x005A051E476D4A0BULL, 0x4A6641004A064007ULL, 0x5D432E2543434542ULL, 0x01246725012400E3ULL},
    {0x00CBDEDE3737BF9DULL, 0x53F9AD63E13DFE5EULL, 0x8B86E49B5D6B3830ULL, 0x4495903805C3009DULL, 0x001522BF46251846ULL, 0xC05B300095AD6EF3ULL, 0xE4535690CBCB6695ULL, 0xC6569D085E5600CBULL},
    {0x00C4D2D2A5A51EADULL, 0x939BB48A118593BBULL, 0x93BB94B48686BAB6ULL, 0xF651588C213E0085ULL, 0x0016B31E850F8A31ULL, 0x8A3EB80E5FD3ED68ULL, 0x7E606F5E6264977FULL, 0x1F41255A1B4100C4ULL},
    {0x008DEBEB5D5D5E65ULL, 0x536B526485BFD903ULL, 0x53033A52BFBFD803ULL, 0x68EE89D837360035ULL, 0x00663B5E3551EEEDULL, 0xEEBC0300EE360035ULL, 0x530D5CB10D0D3B0EULL, 0x01B8951BA3B8008DULL},
    {0x0074676713132323ULL, 0x23132E2E232E3D30ULL, 0x23300D2E2E2E3030ULL, 0x03100E301D103010ULL, 0x20130023301E3000ULL, 0x301E300010203020ULL, 0x33100E0E10103010ULL, 0x000E1E0E02042074ULL}
};
static_assert(gfni_panel_matches_ref(make_gfni_linear64_panel(kArtinSchreierH_ce), kArtinSchreierGfni_ce),
              "GFNI 64x64 bit-matrix packing mismatch across 64 words");

alignas(64) extern const constinit uint64_t kArtinSchreierH[64] = {
    0x19C9369F278ADC02ULL, 0x84B2B22AB2383EE4ULL, 0x84B2B22AB2383EE6ULL, 0x9D7B84B495B3E3F6ULL,
    0x84B2B22AB2383EE2ULL, 0x37C470B49213F790ULL, 0x9D7B84B495B3E3FEULL, 0x0001000A0105137CULL,
    0x84B2B22AB2383EF2ULL, 0x368E964A8EDCE1FCULL, 0x37C470B49213F7B0ULL, 0x19C9368E278FDF4CULL,
    0x9D7B84B495B3E3BEULL, 0x2E4DA23CBC7D4570ULL, 0x0001000A010513FCULL, 0x84F35772BAC24232ULL,
    0x84B2B22AB2383FF2ULL, 0x37C570BA9314E4FCULL, 0x368E964A8EDCE3FCULL, 0xB377C390213CDB0EULL,
    0x37C470B49213F3B0ULL, 0x85ED5A3AA99C24F2ULL, 0x19C9368E278FD74CULL, 0xAABFF0000780000EULL,
    0x9D7B84B495B3F3BEULL, 0x84B6B3DAB03038F2ULL, 0x2E4DA23CBC7D6570ULL, 0x000511EA03494FFCULL,
    0x0001000A010553FCULL, 0xAE0C0220343C6C0EULL, 0x84F35772BAC2C232ULL, 0x800000008000000EULL,
    0x84B2B22AB2393FF2ULL, 0xB376C29C202BC97EULL, 0x37C570BA9316E4FCULL, 0x9C3062488879E6CEULL,
    0x368E964A8ED8E3FCULL, 0x0041E42C08E47E70ULL, 0xB377C3902134DB0EULL, 0x85B9B108A60F56CEULL,
    0x37C470B49203F3B0ULL, 0x19DD3B6E21F3CB4CULL, 0x85ED5A3AA9BC24F2ULL, 0x198DDF682C428AC0ULL,
    0x19C9368E27CFD74CULL, 0x04B7C68431CA84B0ULL, 0xAABFF0000700000EULL, 0x8040655489FFEFBEULL,
    0x9D7B84B494B3F3BEULL, 0x18C1354E32BFA74CULL, 0x84B6B3DAB23038F2ULL, 0xAAF613CC0F74627EULL,
    0x2E4DA23CB87D6570ULL, 0x3248B3D6B3342A8CULL, 0x000511EA0B494FFCULL, 0xB60813C00E70700EULL,
    0x0001000A110553FCULL, 0x1E0D022A05393FFCULL, 0xAE0C0220143C6C0EULL, 0x0E0C0220143C6C00ULL,
    0x84F35772FAC2C232ULL, 0xC041E55948FBFDCEULL, 0x800000000000000EULL, 0x0000000000000000ULL
};
alignas(64) extern const constinit uint64_t kArtinSchreierGfni[8][8] = {
    {0x005DCEC0E8DEDE7EULL, 0xE8FE3717B77E6969ULL, 0xE86980177E5E0049ULL, 0xC93749007E17007EULL, 0x01976997697E0069ULL, 0x001749003737205EULL, 0xC95E20495E5E6937ULL, 0x69207E496920005EULL},
    {0x00915A5AF7F76B57ULL, 0x7EDD2D094D17BE1EULL, 0x7C9C6A2B3731A29AULL, 0x588F3AA2B5A900B7ULL, 0x00CB3C6BB4B5821CULL, 0x80AB9A008F2D8433ULL, 0xF893263A9191BC8FULL, 0x1C26B7381E260091ULL},
    {0x00A9CECE37376737ULL, 0x5D5D630959375E5EULL, 0x50506E6D3F0904E4ULL, 0xEAD7C42413690037ULL, 0x006750673A33045AULL, 0x086D4420F7D3BA8DULL, 0xEA8DBEE489A97AF7ULL, 0x7A9E37C05E9E00A9ULL},
    {0x00E3B9B95F5F1E1BULL, 0x1D592C2A13277D41ULL, 0x1D41342C27274C41ULL, 0x19482544676600C7ULL, 0x005A051E476D4A0BULL, 0x4A6641004A064007ULL, 0x5D432E2543434542ULL, 0x01246725012400E3ULL},
    {0x00CBDEDE3737BF9DULL, 0x53F9AD63E13DFE5EULL, 0x8B86E49B5D6B3830ULL, 0x4495903805C3009DULL, 0x001522BF46251846ULL, 0xC05B300095AD6EF3ULL, 0xE4535690CBCB6695ULL, 0xC6569D085E5600CBULL},
    {0x00C4D2D2A5A51EADULL, 0x939BB48A118593BBULL, 0x93BB94B48686BAB6ULL, 0xF651588C213E0085ULL, 0x0016B31E850F8A31ULL, 0x8A3EB80E5FD3ED68ULL, 0x7E606F5E6264977FULL, 0x1F41255A1B4100C4ULL},
    {0x008DEBEB5D5D5E65ULL, 0x536B526485BFD903ULL, 0x53033A52BFBFD803ULL, 0x68EE89D837360035ULL, 0x00663B5E3551EEEDULL, 0xEEBC0300EE360035ULL, 0x530D5CB10D0D3B0EULL, 0x01B8951BA3B8008DULL},
    {0x0074676713132323ULL, 0x23132E2E232E3D30ULL, 0x23300D2E2E2E3030ULL, 0x03100E301D103010ULL, 0x20130023301E3000ULL, 0x301E300010203020ULL, 0x33100E0E10103010ULL, 0x000E1E0E02042074ULL}
};
extern const constinit ArtinSchreierNibLut kArtinSchreierNib = make_artin_schreier_nib_lut(kArtinSchreierH_ce);
extern const constinit GfniLinear64Panel kGf64Frob7Gfni  = make_gf64_frob_gfni_panel(7u);
extern const constinit GfniLinear64Panel kGf64Frob14Gfni = make_gf64_frob_gfni_panel(14u);
extern const constinit GfniLinear64Panel kGf64Frob28Gfni = make_gf64_frob_gfni_panel(28u);

extern const constinit IsqrtSeedTable kIsqrtSeedTable = make_isqrt_seed_table();
alignas(64) extern const constinit uint16_t kGf64SqByte[256] = {
    0x0000u, 0x0001u, 0x0004u, 0x0005u, 0x0010u, 0x0011u, 0x0014u, 0x0015u, 0x0040u, 0x0041u, 0x0044u, 0x0045u, 0x0050u, 0x0051u, 0x0054u, 0x0055u,
    0x0100u, 0x0101u, 0x0104u, 0x0105u, 0x0110u, 0x0111u, 0x0114u, 0x0115u, 0x0140u, 0x0141u, 0x0144u, 0x0145u, 0x0150u, 0x0151u, 0x0154u, 0x0155u,
    0x0400u, 0x0401u, 0x0404u, 0x0405u, 0x0410u, 0x0411u, 0x0414u, 0x0415u, 0x0440u, 0x0441u, 0x0444u, 0x0445u, 0x0450u, 0x0451u, 0x0454u, 0x0455u,
    0x0500u, 0x0501u, 0x0504u, 0x0505u, 0x0510u, 0x0511u, 0x0514u, 0x0515u, 0x0540u, 0x0541u, 0x0544u, 0x0545u, 0x0550u, 0x0551u, 0x0554u, 0x0555u,
    0x1000u, 0x1001u, 0x1004u, 0x1005u, 0x1010u, 0x1011u, 0x1014u, 0x1015u, 0x1040u, 0x1041u, 0x1044u, 0x1045u, 0x1050u, 0x1051u, 0x1054u, 0x1055u,
    0x1100u, 0x1101u, 0x1104u, 0x1105u, 0x1110u, 0x1111u, 0x1114u, 0x1115u, 0x1140u, 0x1141u, 0x1144u, 0x1145u, 0x1150u, 0x1151u, 0x1154u, 0x1155u,
    0x1400u, 0x1401u, 0x1404u, 0x1405u, 0x1410u, 0x1411u, 0x1414u, 0x1415u, 0x1440u, 0x1441u, 0x1444u, 0x1445u, 0x1450u, 0x1451u, 0x1454u, 0x1455u,
    0x1500u, 0x1501u, 0x1504u, 0x1505u, 0x1510u, 0x1511u, 0x1514u, 0x1515u, 0x1540u, 0x1541u, 0x1544u, 0x1545u, 0x1550u, 0x1551u, 0x1554u, 0x1555u,
    0x4000u, 0x4001u, 0x4004u, 0x4005u, 0x4010u, 0x4011u, 0x4014u, 0x4015u, 0x4040u, 0x4041u, 0x4044u, 0x4045u, 0x4050u, 0x4051u, 0x4054u, 0x4055u,
    0x4100u, 0x4101u, 0x4104u, 0x4105u, 0x4110u, 0x4111u, 0x4114u, 0x4115u, 0x4140u, 0x4141u, 0x4144u, 0x4145u, 0x4150u, 0x4151u, 0x4154u, 0x4155u,
    0x4400u, 0x4401u, 0x4404u, 0x4405u, 0x4410u, 0x4411u, 0x4414u, 0x4415u, 0x4440u, 0x4441u, 0x4444u, 0x4445u, 0x4450u, 0x4451u, 0x4454u, 0x4455u,
    0x4500u, 0x4501u, 0x4504u, 0x4505u, 0x4510u, 0x4511u, 0x4514u, 0x4515u, 0x4540u, 0x4541u, 0x4544u, 0x4545u, 0x4550u, 0x4551u, 0x4554u, 0x4555u,
    0x5000u, 0x5001u, 0x5004u, 0x5005u, 0x5010u, 0x5011u, 0x5014u, 0x5015u, 0x5040u, 0x5041u, 0x5044u, 0x5045u, 0x5050u, 0x5051u, 0x5054u, 0x5055u,
    0x5100u, 0x5101u, 0x5104u, 0x5105u, 0x5110u, 0x5111u, 0x5114u, 0x5115u, 0x5140u, 0x5141u, 0x5144u, 0x5145u, 0x5150u, 0x5151u, 0x5154u, 0x5155u,
    0x5400u, 0x5401u, 0x5404u, 0x5405u, 0x5410u, 0x5411u, 0x5414u, 0x5415u, 0x5440u, 0x5441u, 0x5444u, 0x5445u, 0x5450u, 0x5451u, 0x5454u, 0x5455u,
    0x5500u, 0x5501u, 0x5504u, 0x5505u, 0x5510u, 0x5511u, 0x5514u, 0x5515u, 0x5540u, 0x5541u, 0x5544u, 0x5545u, 0x5550u, 0x5551u, 0x5554u, 0x5555u
};

} // namespace ocelot

namespace ocelot {
namespace {

static inline void spin_pause() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(_M_ARM64) && defined(_WIN32)
    YieldProcessor();
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#endif
}

static uint64_t g_dispatch_lock_epoch = 0ULL;
static uint64_t g_salt_lock_epoch     = 0ULL;

#if OCELOT_HAS_POSIX_FORK
static uint64_t g_fork_epoch  = 1ULL;
/*
 * Fork-recoverable one-time pthread_atfork registration word [R3-P1-04, R3-P1-05]:
 *   - 0ULL                      : unregistered
 *   - kAtforkBusy | owner_pid   : registration in flight in `owner_pid`
 *   - kAtforkReady              : child handler verified installed in libc (`rc == 0`)
 *
 * Recoverability across concurrent `fork()` during registration:
 *   1. If `fork()` fires AFTER `pthread_atfork` installed `ocelot_atfork_child_handler` in libc
 *      but BEFORE the parent thread stored `kAtforkReady`, libc runs `ocelot_atfork_child_handler()`
 *      in the child, which advances `g_fork_epoch`, clears locks, and publishes `kAtforkReady` (`0` duplicate registrations).
 *   2. If `fork()` fires BEFORE `pthread_atfork` completed in the parent, the registering thread vanishes
 *      and `ocelot_atfork_child_handler` did not run; the child observes `owner_pid != child_pid`,
 *      takes over `kAtforkBusy | child_pid` via CAS, repairs `g_fork_epoch` and inherited locks once,
 *      and installs `pthread_atfork` with CAS-validated publication (`0` live same-process displacement [R5-P1-05]).
 */
static constexpr uint64_t kAtforkStateMask = 3ULL << 62;
static constexpr uint64_t kAtforkPidMask   = (1ULL << 62) - 1ULL;
static constexpr uint64_t kAtforkBusy      = 1ULL << 62;
static constexpr uint64_t kAtforkReady     = 2ULL << 62;
static uint64_t g_atfork_word = 0ULL;

static inline uint64_t current_atfork_pid_tag() noexcept {
    const uint64_t raw_pid = static_cast<uint64_t>(getpid()) & kAtforkPidMask;
    return (raw_pid != 0ULL) ? raw_pid : 1ULL;
}

static void ocelot_atfork_child_handler() noexcept {
    (void)__atomic_add_fetch(&g_fork_epoch, 1ULL, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_dispatch_lock_epoch, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_salt_lock_epoch, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_atfork_word, kAtforkReady, __ATOMIC_RELEASE);
}

static bool ensure_atfork_registered() noexcept {
    uint64_t w = __atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE);
    if ((w & kAtforkStateMask) == kAtforkReady) return true;

    const uint64_t my_pid = current_atfork_pid_tag();
    const uint64_t my_busy = kAtforkBusy | my_pid;

    for (uint32_t spins = 0u; spins < 500000u; ++spins) {
        w = __atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE);
        const uint64_t st = w & kAtforkStateMask;
        if (st == kAtforkReady) return true;

        if (st == 0ULL) {
            uint64_t expected = 0ULL;
            if (__atomic_compare_exchange_n(
                    &g_atfork_word, &expected, my_busy, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                const int rc = pthread_atfork(nullptr, nullptr, ocelot_atfork_child_handler);
                if (rc != 0) {
                    uint64_t exp_fail = my_busy;
                    (void)__atomic_compare_exchange_n(
                        &g_atfork_word, &exp_fail, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                    return (exp_fail & kAtforkStateMask) == kAtforkReady;
                }
                uint64_t exp_done = my_busy;
                (void)__atomic_compare_exchange_n(
                    &g_atfork_word, &exp_done, kAtforkReady, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                return true;
            }
            continue;
        }

        const uint64_t owner_pid = w & kAtforkPidMask;
        if (owner_pid != my_pid) {
            uint64_t expected = w;
            if (__atomic_compare_exchange_n(
                    &g_atfork_word, &expected, my_busy, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                /* Verified process transition across pre-install fork(): repair epoch/locks & install handler */
                (void)__atomic_add_fetch(&g_fork_epoch, 1ULL, __ATOMIC_SEQ_CST);
                __atomic_store_n(&g_dispatch_lock_epoch, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_salt_lock_epoch, 0ULL, __ATOMIC_RELEASE);
                const int rc = pthread_atfork(nullptr, nullptr, ocelot_atfork_child_handler);
                if (rc != 0) {
                    uint64_t exp_fail = my_busy;
                    (void)__atomic_compare_exchange_n(
                        &g_atfork_word, &exp_fail, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                    return (exp_fail & kAtforkStateMask) == kAtforkReady;
                }
                uint64_t exp_done = my_busy;
                (void)__atomic_compare_exchange_n(
                    &g_atfork_word, &exp_done, kAtforkReady, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                return true;
            }
            continue;
        }

        spin_pause();
    }
    return (__atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE) & kAtforkStateMask) == kAtforkReady;
}
#endif

static inline bool try_current_fork_epoch(uint64_t& out_epoch) noexcept {
#if OCELOT_HAS_POSIX_FORK
    if (!ensure_atfork_registered()) {
        out_epoch = 0ULL;
        return false;
    }
    const uint64_t e = __atomic_load_n(&g_fork_epoch, __ATOMIC_ACQUIRE);
    out_epoch = (e != 0ULL) ? e : 1ULL;
    return true;
#else
    out_epoch = 1ULL;
    return true;
#endif
}

/*
 * Fork-epoch-tagged spinlock (`0` = unlocked, else owner `fork_epoch` >= 1).
 * Immune to numeric PID aliasing across intermediate forks or PID namespaces [R2-P1-04].
 */
static inline void acquire_epoch_spinlock(uint64_t* lock_var, uint64_t cur_epoch) noexcept {
    for (;;) {
        uint64_t cur = __atomic_load_n(lock_var, __ATOMIC_ACQUIRE);
        if (cur == 0ULL || cur != cur_epoch) {
            if (__atomic_compare_exchange_n(
                    lock_var, &cur, cur_epoch, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                return;
            }
        }
        spin_pause();
    }
}

static inline void release_epoch_spinlock(uint64_t* lock_var) noexcept {
    __atomic_store_n(lock_var, 0ULL, __ATOMIC_RELEASE);
}

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
[[maybe_unused]] static inline uint64_t xgetbv_u64(uint32_t idx) noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return _xgetbv(idx);
#elif defined(__x86_64__) || defined(__i386__)
    uint32_t eax = 0, edx = 0;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(idx));
    return (static_cast<uint64_t>(edx) << 32) | eax;
#else
    (void)idx;
    return 0ULL;
#endif
}

enum X86CapBits : uint32_t {
    kCapInitDone        = 1u << 0,
    kCapSsse3Pclmul     = 1u << 1,
    kCapAvx2Pclmul      = 1u << 2,
    kCapAvx2GfniVpclmul = 1u << 3,
    kCapAvx512Vpclmul   = 1u << 4,
    kCapAvx512GfniVaes  = 1u << 5,
    kCapSsse3Only       = 1u << 6
};

static uint32_t g_x86_caps_cache = 0u;

[[maybe_unused]] static uint32_t compute_x86_caps_raw() noexcept {
    uint32_t c = kCapInitDone;
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    int regs0[4] = {0, 0, 0, 0};
    __cpuid(regs0, 0);
    const unsigned max_leaf = static_cast<unsigned>(regs0[0]);
    if (max_leaf >= 1u) {
        int regs1[4] = {0, 0, 0, 0};
        __cpuid(regs1, 1);
        const unsigned ecx = static_cast<unsigned>(regs1[2]);
        const bool has_ssse3   = (ecx & (1u << 9))  != 0;
        const bool has_pclmul  = (ecx & (1u << 1))  != 0;
        const bool has_popcnt  = (ecx & (1u << 23)) != 0;
        const bool has_aesni   = (ecx & (1u << 25)) != 0;
        const bool has_osxsave = (ecx & (1u << 27)) != 0;
        const bool has_avx     = (ecx & (1u << 28)) != 0;
        if (has_ssse3) c |= kCapSsse3Only;
        if (has_ssse3 && has_pclmul) c |= kCapSsse3Pclmul;
        if (has_osxsave && has_avx && max_leaf >= 7u) {
            const uint64_t xcr0 = xgetbv_u64(0);
            const bool os_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
            const bool os_zmm = (xcr0 & 0xE6ULL) == 0xE6ULL;
            if (os_ymm) {
                int regs7[4] = {0, 0, 0, 0};
                __cpuidex(regs7, 7, 0);
                const unsigned ebx7 = static_cast<unsigned>(regs7[1]);
                const unsigned ecx7 = static_cast<unsigned>(regs7[2]);
                const bool has_bmi1     = (ebx7 & (1u << 3))  != 0;
                const bool has_avx2     = (ebx7 & (1u << 5))  != 0;
                const bool has_bmi2     = (ebx7 & (1u << 8))  != 0;
                const bool has_gfni     = (ecx7 & (1u << 8))  != 0;
                const bool has_vaes     = (ecx7 & (1u << 9))  != 0;
                const bool has_vpclmul  = (ecx7 & (1u << 10)) != 0;
                const bool has_avx512f  = (ebx7 & (1u << 16)) != 0;
                const bool has_avx512dq = (ebx7 & (1u << 17)) != 0;
                const bool has_avx512bw = (ebx7 & (1u << 30)) != 0;
                const bool has_avx512vl = (ebx7 & (1u << 31)) != 0;
                bool has_lzcnt = false;
                int ext0[4] = {0, 0, 0, 0};
                __cpuid(ext0, static_cast<int>(0x80000000u));
                if (static_cast<unsigned>(ext0[0]) >= 0x80000001u) {
                    int ext1[4] = {0, 0, 0, 0};
                    __cpuid(ext1, static_cast<int>(0x80000001u));
                    has_lzcnt = (static_cast<unsigned>(ext1[2]) & (1u << 5)) != 0;
                }
                const bool base_avx2 = has_avx2 && has_pclmul && has_aesni &&
                                       has_bmi1 && has_bmi2 && has_lzcnt && has_popcnt;
                if (base_avx2) {
                    c |= kCapAvx2Pclmul;
                    if (has_gfni && has_vpclmul && has_vaes) {
                        c |= kCapAvx2GfniVpclmul;
                    }
                    if (os_zmm && has_avx512f && has_avx512bw && has_avx512vl &&
                        has_avx512dq && has_vpclmul) {
                        c |= kCapAvx512Vpclmul;
                        if (has_gfni && has_vaes) {
                            c |= kCapAvx512GfniVaes;
                        }
                    }
                }
            }
        }
    }
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(0, &eax, &ebx, &ecx, &edx) && eax >= 1u) {
        const unsigned max_leaf = eax;
        __get_cpuid(1, &eax, &ebx, &ecx, &edx);
        const bool has_ssse3   = (ecx & (1u << 9))  != 0;
        const bool has_pclmul  = (ecx & (1u << 1))  != 0;
        const bool has_popcnt  = (ecx & (1u << 23)) != 0;
        const bool has_aesni   = (ecx & (1u << 25)) != 0;
        const bool has_osxsave = (ecx & (1u << 27)) != 0;
        const bool has_avx     = (ecx & (1u << 28)) != 0;
        if (has_ssse3) c |= kCapSsse3Only;
        if (has_ssse3 && has_pclmul) c |= kCapSsse3Pclmul;
        if (has_osxsave && has_avx && max_leaf >= 7u) {
            const uint64_t xcr0 = xgetbv_u64(0);
            const bool os_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
            const bool os_zmm = (xcr0 & 0xE6ULL) == 0xE6ULL;
            if (os_ymm) {
                unsigned eax7 = 0, ebx7 = 0, ecx7 = 0, edx7 = 0;
                __get_cpuid_count(7, 0, &eax7, &ebx7, &ecx7, &edx7);
                const bool has_bmi1    = (ebx7 & (1u << 3))  != 0;
                const bool has_avx2    = (ebx7 & (1u << 5))  != 0;
                const bool has_bmi2    = (ebx7 & (1u << 8))  != 0;
                const bool has_gfni    = (ecx7 & (1u << 8))  != 0;
                const bool has_vaes    = (ecx7 & (1u << 9))  != 0;
                const bool has_vpclmul = (ecx7 & (1u << 10)) != 0;
                const bool has_avx512f  = (ebx7 & (1u << 16)) != 0;
                const bool has_avx512dq = (ebx7 & (1u << 17)) != 0;
                const bool has_avx512bw = (ebx7 & (1u << 30)) != 0;
                const bool has_avx512vl = (ebx7 & (1u << 31)) != 0;

                bool has_lzcnt = false;
                unsigned ext_max = 0, ext_b = 0, ext_c = 0, ext_d = 0;
                if (__get_cpuid(0x80000000u, &ext_max, &ext_b, &ext_c, &ext_d) &&
                    ext_max >= 0x80000001u) {
                    unsigned e1a = 0, e1b = 0, e1c = 0, e1d = 0;
                    __get_cpuid(0x80000001u, &e1a, &e1b, &e1c, &e1d);
                    has_lzcnt = (e1c & (1u << 5)) != 0;
                }

                const bool base_avx2 = has_avx2 && has_pclmul && has_aesni &&
                                       has_bmi1 && has_bmi2 && has_lzcnt && has_popcnt;
                if (base_avx2) {
                    c |= kCapAvx2Pclmul;
                    if (has_gfni && has_vpclmul && has_vaes) {
                        c |= kCapAvx2GfniVpclmul;
                    }
                    if (os_zmm && has_avx512f && has_avx512bw && has_avx512vl &&
                        has_avx512dq && has_vpclmul) {
                        c |= kCapAvx512Vpclmul;
                        if (has_gfni && has_vaes) {
                            c |= kCapAvx512GfniVaes;
                        }
                    }
                }
            }
        }
    }
#endif
    return c;
}

[[maybe_unused]] static uint32_t detect_x86_caps_once() noexcept {
    uint32_t cached = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
    if ((cached & kCapInitDone) != 0u) return cached;

    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return compute_x86_caps_raw();
    }
    acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
    cached = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_RELAXED);
    if ((cached & kCapInitDone) == 0u) {
        cached = compute_x86_caps_raw();
        __atomic_store_n(&g_x86_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_dispatch_lock_epoch);
    return cached;
}
#endif

static inline bool str_eq_ci_ascii(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned ca = static_cast<unsigned char>(*a++);
        unsigned cb = static_cast<unsigned char>(*b++);
        if (ca - 65u < 26u) ca += 32u;
        if (cb - 65u < 26u) cb += 32u;
        if (ca != cb) return false;
    }
    return *a == *b;
}

static inline ocelot_isa_t parse_isa_token_str(const char* s) noexcept {
    if (!s || !s[0]) return OCELOT_ISA_AUTO;
    char* end = nullptr;
    const long v = strtol(s, &end, 10);
    if (end && *end == 0 && v >= 1 && v <= 9) {
        return static_cast<ocelot_isa_t>(v);
    }
    if (str_eq_ci_ascii(s, "auto")) return OCELOT_ISA_AUTO;
    if (str_eq_ci_ascii(s, "scalar")) return OCELOT_ISA_SCALAR;
    if (str_eq_ci_ascii(s, "ssse3")) return OCELOT_ISA_SSSE3;
    if (str_eq_ci_ascii(s, "avx2")) return OCELOT_ISA_AVX2;
    if (str_eq_ci_ascii(s, "avx2_gfni")) return OCELOT_ISA_AVX2_GFNI;
    if (str_eq_ci_ascii(s, "avx512")) return OCELOT_ISA_AVX512;
    if (str_eq_ci_ascii(s, "avx512_gfni") || str_eq_ci_ascii(s, "avx512_gfni_vaes")) {
        return OCELOT_ISA_AVX512_GFNI_VAES;
    }
    if (str_eq_ci_ascii(s, "v80") || str_eq_ci_ascii(s, "neon") || str_eq_ci_ascii(s, "neon_v80")) {
        return OCELOT_ISA_NEON_V80;
    }
    if (str_eq_ci_ascii(s, "pmull") || str_eq_ci_ascii(s, "neon_pmull") ||
        str_eq_ci_ascii(s, "sha3")  || str_eq_ci_ascii(s, "neon_sha3")) {
        return OCELOT_ISA_NEON_PMULL;
    }
    if (str_eq_ci_ascii(s, "wasm") || str_eq_ci_ascii(s, "wasm_simd128")) {
        return OCELOT_ISA_WASM_SIMD128;
    }
    return OCELOT_ISA_AUTO;
}

#if defined(__aarch64__) || defined(_M_ARM64)
enum Arm64CapBits : uint32_t {
    kArmCapInitDone = 1u << 0,
    kArmCapNeon     = 1u << 1,
    kArmCapPmullAes = 1u << 2,
    kArmCapSha3     = 1u << 3,
    kArmCapDotProd  = 1u << 4,
    kArmCapI8mm     = 1u << 5,
    kArmCapSve2     = 1u << 6
};

enum Arm64SubtierReq : uint32_t {
    kArmSubtierAuto  = 0u,
    kArmSubtierV80   = 1u,
    kArmSubtierPmull = 2u,
    kArmSubtierSha3  = 3u
};

static uint32_t g_arm64_caps_cache = 0u;

#if defined(__APPLE__)
/* Every Apple arm64 CPU has AES + PMULL, while FEAT_* sysctl keys appeared in iOS 15 / macOS 12.
 * `if_missing` applies only when both `name` and `legacy` return ENOENT; explicit 0 is always honored. */
static inline bool apple_arm_feature(const char* name, const char* legacy = nullptr, bool if_missing = false) noexcept {
    int val = 0;
    size_t sz = sizeof(val);
    if (sysctlbyname(name, &val, &sz, nullptr, 0) == 0) {
        return sz == sizeof(val) && val != 0;
    }
    if (errno != ENOENT) return false;
    if (legacy != nullptr) {
        val = 0;
        sz = sizeof(val);
        if (sysctlbyname(legacy, &val, &sz, nullptr, 0) == 0) {
            return sz == sizeof(val) && val != 0;
        }
        if (errno != ENOENT) return false;
    }
    return if_missing;
}
#endif

static uint32_t compute_arm64_caps_raw() noexcept {
    uint32_t c = kArmCapInitDone;
#if defined(__linux__) || defined(__ANDROID__)
    const unsigned long hw  = getauxval(AT_HWCAP);
    const unsigned long hw2 = getauxval(AT_HWCAP2);
    const bool has_neon  = (hw & HWCAP_ASIMD) != 0UL;
    const bool has_pmull = (hw & HWCAP_PMULL) != 0UL;
    const bool has_aes   = (hw & HWCAP_AES) != 0UL;
    if (has_neon) {
        c |= kArmCapNeon;
        if (has_pmull && has_aes) {
            c |= kArmCapPmullAes;
            if ((hw & HWCAP_SHA3) != 0UL) c |= kArmCapSha3;
        }
        if ((hw & HWCAP_ASIMDDP) != 0UL) c |= kArmCapDotProd;
        if ((hw2 & HWCAP2_I8MM) != 0UL)  c |= kArmCapI8mm;
        if ((hw2 & HWCAP2_SVE2) != 0UL)  c |= kArmCapSve2;
    }
#elif defined(__APPLE__)
    c |= kArmCapNeon;
    const bool has_pmull   = apple_arm_feature("hw.optional.arm.FEAT_PMULL", "hw.optional.armv8_pmull", true);
    const bool has_aes     = apple_arm_feature("hw.optional.arm.FEAT_AES",   "hw.optional.armv8_aes",   true);
    const bool has_sha3    = apple_arm_feature("hw.optional.arm.FEAT_SHA3",  "hw.optional.armv8_2_sha3", false);
    const bool has_dotprod = apple_arm_feature("hw.optional.arm.FEAT_DotProd", "hw.optional.armv8_2_dp", false);
    const bool has_i8mm    = apple_arm_feature("hw.optional.arm.FEAT_I8MM", nullptr, false);
    if (has_pmull && has_aes) {
        c |= kArmCapPmullAes;
        if (has_sha3) c |= kArmCapSha3;
    }
    if (has_dotprod) c |= kArmCapDotProd;
    if (has_i8mm)    c |= kArmCapI8mm;
#elif defined(_WIN32)
    c |= kArmCapNeon;
    if (IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)) {
        c |= kArmCapPmullAes;
#  if defined(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE)
        if (IsProcessorFeaturePresent(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE)) c |= kArmCapSha3;
#  endif
    }
#else
    c |= kArmCapNeon;
#endif
    return c;
}

static uint32_t detect_arm64_caps_once() noexcept {
    uint32_t cached = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_ACQUIRE);
    if ((cached & kArmCapInitDone) != 0u) return cached;

    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return compute_arm64_caps_raw();
    }
    acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
    cached = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_RELAXED);
    if ((cached & kArmCapInitDone) == 0u) {
        cached = compute_arm64_caps_raw();
        __atomic_store_n(&g_arm64_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_dispatch_lock_epoch);
    return cached;
}

static Arm64SubtierReq parse_arm64_subtier_env() noexcept {
#if OCELOT_HAS_STDLIB_ENV
    const char* sub = getenv("OCELOT_FORCE_ARM64_SUBTIER");
    if (sub && sub[0]) {
        if (str_eq_ci_ascii(sub, "v80") || str_eq_ci_ascii(sub, "neon") || str_eq_ci_ascii(sub, "neon_v80")) {
            return kArmSubtierV80;
        }
        if (str_eq_ci_ascii(sub, "pmull") || str_eq_ci_ascii(sub, "neon_pmull")) {
            return kArmSubtierPmull;
        }
        if (str_eq_ci_ascii(sub, "sha3") || str_eq_ci_ascii(sub, "neon_sha3")) {
            return kArmSubtierSha3;
        }
        return kArmSubtierAuto;
    }
    const char* fisa = getenv("OCELOT_FORCE_ISA");
    if (fisa && fisa[0]) {
        if (str_eq_ci_ascii(fisa, "v80") || str_eq_ci_ascii(fisa, "neon") || str_eq_ci_ascii(fisa, "neon_v80")) {
            return kArmSubtierV80;
        }
        if (str_eq_ci_ascii(fisa, "pmull") || str_eq_ci_ascii(fisa, "neon_pmull")) {
            return kArmSubtierPmull;
        }
        if (str_eq_ci_ascii(fisa, "sha3") || str_eq_ci_ascii(fisa, "neon_sha3")) {
            return kArmSubtierSha3;
        }
    }
#endif
    return kArmSubtierAuto;
}
#endif

/* Cached once per process under single-init lock to avoid repeated getenv() races and CPUID traps [C10, P2-02] */
static uint32_t g_env_isa_cache = 0u; /* bit 8 = init, bits 0..7 = ocelot_isa_t */

static ocelot_isa_t parse_env_isa_locked() noexcept {
    uint32_t cached = __atomic_load_n(&g_env_isa_cache, __ATOMIC_RELAXED);
    if ((cached & 0x100u) != 0u) {
        return static_cast<ocelot_isa_t>(cached & 0xFFu);
    }
    ocelot_isa_t parsed = OCELOT_ISA_AUTO;
#if OCELOT_HAS_STDLIB_ENV
    const char* env = getenv("OCELOT_FORCE_ISA");
    if (env && env[0]) {
        parsed = parse_isa_token_str(env);
    }
#endif
    __atomic_store_n(&g_env_isa_cache, 0x100u | static_cast<uint32_t>(parsed), __ATOMIC_RELEASE);
    return parsed;
}

static const OcelotKernelTable* try_get_compiled_isa_unlocked(
    ocelot_isa_t req,
    bool already_holding_dispatch_lock) noexcept {
    switch (req) {
        case OCELOT_ISA_SCALAR:
            return ocelot_get_kernels_scalar();
        case OCELOT_ISA_SSSE3:
#if defined(OCELOT_HAS_KERNEL_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapSsse3Pclmul) != 0u) return ocelot_get_kernels_ssse3();
        }
#else
            (void)already_holding_dispatch_lock;
#endif
            return nullptr;
        case OCELOT_ISA_AVX2:
#if defined(OCELOT_HAS_KERNEL_AVX2) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx2Pclmul) != 0u) return ocelot_get_kernels_avx2();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX2_GFNI:
#if defined(OCELOT_HAS_KERNEL_AVX2_GFNI) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx2GfniVpclmul) != 0u) return ocelot_get_kernels_avx2_gfni();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX512:
#if defined(OCELOT_HAS_KERNEL_AVX512) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx512Vpclmul) != 0u) return ocelot_get_kernels_avx512();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX512_GFNI_VAES:
#if defined(OCELOT_HAS_KERNEL_AVX512_GFNI_VAES) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx512GfniVaes) != 0u) return ocelot_get_kernels_avx512_gfni_vaes();
        }
#endif
            return nullptr;
        case OCELOT_ISA_NEON_V80:
#if defined(OCELOT_HAS_KERNEL_NEON_V80) && (defined(__aarch64__) || defined(_M_ARM64))
        {
            uint32_t caps = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kArmCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_arm64_caps_raw();
                    __atomic_store_n(&g_arm64_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_arm64_caps_once();
                }
            }
            if ((caps & kArmCapNeon) != 0u) return ocelot_get_kernels_neon_v80();
        }
#endif
            return nullptr;
        case OCELOT_ISA_NEON_PMULL:
#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && (defined(__aarch64__) || defined(_M_ARM64))
        {
            const Arm64SubtierReq subtier = parse_arm64_subtier_env();
            if (subtier == kArmSubtierV80) {
                return nullptr;
            }
            uint32_t caps = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kArmCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_arm64_caps_raw();
                    __atomic_store_n(&g_arm64_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_arm64_caps_once();
                }
            }
            if ((caps & kArmCapPmullAes) != 0u) {
                if (subtier == kArmSubtierSha3) {
                    return ((caps & kArmCapSha3) != 0u) ? ocelot_get_kernels_neon_sha3() : nullptr;
                }
                if (subtier == kArmSubtierPmull) {
                    return ocelot_get_kernels_neon_pmull();
                }
                if ((caps & kArmCapSha3) != 0u) {
                    return ocelot_get_kernels_neon_sha3();
                }
                return ocelot_get_kernels_neon_pmull();
            }
        }
#endif
            return nullptr;
        case OCELOT_ISA_WASM_SIMD128:
#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128) && (defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__))
            return ocelot_get_kernels_wasm_simd128();
#else
            return nullptr;
#endif
        default:
            return nullptr;
    }
}

static const OcelotKernelTable* g_auto_kt_cache = nullptr;
static uint32_t g_auto_status_cache = 0u; /* bit 8 = init, bits 0..7 = ocelot_status_t */

/* Fork-epoch-safe per-process CSPRNG base secret for internal ArenaKeySet tables [C1, R2-P1-04, N4] */
static uint64_t g_salt_ready_epoch = 0ULL;
static uint64_t g_salt_base_k0     = 0ULL;
static uint64_t g_salt_base_k1     = 0ULL;
static uint64_t g_salt_seq         = 0ULL;

static inline uint64_t mix64_salt(uint64_t z) noexcept {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

#if OCELOT_HAS_POSIX_FORK && !(defined(__ANDROID__) && (__ANDROID_API__ < 28)) && !defined(__APPLE__) && !defined(__FreeBSD__) && !defined(__OpenBSD__) && !defined(__NetBSD__)
static size_t fill_from_dev_urandom(uint8_t* dst, size_t need) noexcept {
    int fd = -1;
    for (;;) {
#ifdef O_CLOEXEC
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
#else
        fd = open("/dev/urandom", O_RDONLY);
#endif
        if (fd >= 0 || errno != EINTR) break;
    }
    if (fd < 0) return 0u;
    size_t got = 0u;
    while (got < need) {
        const ssize_t nr = read(fd, dst + got, need - got);
        if (nr > 0) {
            got += static_cast<size_t>(nr);
            continue;
        }
        if (nr < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
    return got;
}
#endif

static bool fill_os_csprng_16b(uint8_t out[16], uint64_t& out_time_mix) noexcept {
    out_time_mix = 0x243F6A8885A308D3ULL;
#if defined(__ANDROID__) && (__ANDROID_API__ < 28)
    /* Android Bionic added getrandom() in API 28; arc4random_buf() is available since API 17 */
    arc4random_buf(out, 16u);
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    out_time_mix = (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                   static_cast<uint64_t>(ts.tv_nsec) ^
                   static_cast<uint64_t>(getpid());
    return true;
#elif defined(__linux__)
    size_t filled = 0u;
    while (filled < 16u) {
        const ssize_t got = getrandom(out + filled, 16u - filled, 0u);
        if (got > 0) {
            filled += static_cast<size_t>(got);
            continue;
        }
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    if (filled < 16u) {
        filled += fill_from_dev_urandom(out + filled, 16u - filled);
    }
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    out_time_mix = (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                   static_cast<uint64_t>(ts.tv_nsec) ^
                   static_cast<uint64_t>(getpid());
    return (filled == 16u);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, 16u);
    out_time_mix = static_cast<uint64_t>(getpid());
    return true;
#elif OCELOT_HAS_POSIX_FORK
    /* Generic POSIX target: checked /dev/urandom entropy provider [R2-P2-07] */
    const size_t filled = fill_from_dev_urandom(out, 16u);
    out_time_mix = static_cast<uint64_t>(getpid());
    return (filled == 16u);
#elif defined(_WIN32)
    const NTSTATUS rc = BCryptGenRandom(nullptr, out, 16u, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    out_time_mix = static_cast<uint64_t>(qpc.QuadPart);
    return (rc == 0);
#elif defined(__wasi__)
    return (__wasi_random_get(out, 16u) == 0);
#elif defined(__EMSCRIPTEN__)
    return (getentropy(out, 16u) == 0);
#elif defined(__wasm__)
    /*
     * Freestanding wasm32-unknown-unknown (no WASI / Emscripten OS syscall table) [N4, P2-12]:
     *   - Embedding hosts processing untrusted collision-adversarial local keys on bare wasm32 may compile with
     *     `-DOCELOT_WASM_HOST_ENTROPY_FN=<import_fn>` (`extern "C" int import_fn(uint8_t* out16, size_t len)` -> 0 on success)
     *     to supply true host CSPRNG entropy without changing the unified 50-symbol OCELOT_1.0 C99 ABI.
     *   - Without an imported host RNG, local `ArenaKeySet` salting falls back to per-session KDF mixing
     *     (`fallback_prf` in `ocelot_next_local_hash_salt`) + stack address mixing (reduced local-table DoS
     *     unpredictability when `session_id` is public; wire PRFs remain 100% keyed by `session_id` + `channel_exporter`).
     */
#  if defined(OCELOT_WASM_HOST_ENTROPY_FN)
    out_time_mix = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(out));
    return (::OCELOT_WASM_HOST_ENTROPY_FN(out, 16u) == 0);
#  else
    const uint64_t addr_mix = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(out));
    const uint64_t s0 = mix64_salt(addr_mix ^ 0x5741534D33325F30ULL);
    const uint64_t s1 = mix64_salt((addr_mix + 0x9E3779B97F4A7C15ULL) ^ 0x5741534D33325F31ULL);
    core_store_le64(out + 0, s0);
    core_store_le64(out + 8, s1);
    out_time_mix = addr_mix;
    return true;
#  endif
#else
    (void)out;
    return false;
#endif
}

static bool ensure_local_salt_for_current_process() noexcept {
    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return false;
    }
    if (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_ACQUIRE) == cur_epoch) {
        return true;
    }

    /* Fetch OS entropy OUTSIDE global spinlock so blocking syscalls never stall threads [Fable N4] */
    uint8_t entropy[16] = {};
    uint64_t t_mix = 0ULL;
    const bool ok = fill_os_csprng_16b(entropy, t_mix);
    if (!ok) {
        return (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_ACQUIRE) == cur_epoch);
    }

    acquire_epoch_spinlock(&g_salt_lock_epoch, cur_epoch);
    if (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_RELAXED) != cur_epoch) {
        const uint64_t aslr0 = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(&ensure_local_salt_for_current_process));
        const uint64_t aslr1 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(entropy));
        const uint64_t e0 = core_load_le64(entropy + 0) ^
                            mix64_salt(aslr0 ^ t_mix ^ (cur_epoch * 0x9E3779B97F4A7C15ULL));
        const uint64_t e1 = core_load_le64(entropy + 8) ^
                            mix64_salt(aslr1 ^ (t_mix * 0xBF58476D1CE4E5B9ULL) ^ cur_epoch);
        __atomic_store_n(&g_salt_base_k0, mix64_salt(e0), __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_base_k1, mix64_salt(e1 ^ 0x6A09E667F3BCC908ULL), __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_seq, 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_ready_epoch, cur_epoch, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_salt_lock_epoch);
    return true;
}

} // namespace

bool ocelot_next_local_hash_salt(
    uint64_t& out_k0,
    uint64_t& out_k1,
    const OcelotPrfCtx* fallback_prf) noexcept {
    if (!ensure_local_salt_for_current_process()) {
        out_k0 = 0ULL;
        out_k1 = 0ULL;
        return false;
    }
    const uint64_t seq = __atomic_fetch_add(&g_salt_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    const uint64_t b0 = __atomic_load_n(&g_salt_base_k0, __ATOMIC_RELAXED);
    const uint64_t b1 = __atomic_load_n(&g_salt_base_k1, __ATOMIC_RELAXED);
    uint64_t p0 = 0ULL, p1 = 0ULL;
    if (fallback_prf) {
        p0 = fallback_prf->sip_item_k0 ^ fallback_prf->sip_mix_k0;
        p1 = fallback_prf->sip_item_k1 ^ fallback_prf->sip_mix_k1;
    }
    out_k0 = mix64_salt((b0 ^ p0) + seq * 0x9E3779B97F4A7C15ULL);
    out_k1 = mix64_salt((b1 ^ p1) + seq * 0xBF58476D1CE4E5B9ULL);
    return true;
}

static ocelot_isa_t parse_env_isa_uncached() noexcept {
    ocelot_isa_t env_req = OCELOT_ISA_AUTO;
#if OCELOT_HAS_STDLIB_ENV
    const char* env = getenv("OCELOT_FORCE_ISA");
    if (env && env[0]) {
        env_req = parse_isa_token_str(env);
    }
#endif
    return env_req;
}

const OcelotKernelTable* ocelot_resolve_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out) noexcept {
    if (isa_override == OCELOT_ISA_AUTO) {
        uint32_t st_cached = __atomic_load_n(&g_auto_status_cache, __ATOMIC_ACQUIRE);
        if ((st_cached & 0x100u) != 0u) {
            if (status_out) *status_out = static_cast<ocelot_status_t>(st_cached & 0xFFu);
            return __atomic_load_n(&g_auto_kt_cache, __ATOMIC_RELAXED);
        }

        uint64_t cur_epoch = 0ULL;
        const bool have_epoch = try_current_fork_epoch(cur_epoch);
        if (!have_epoch) {
            const ocelot_isa_t env_req = parse_env_isa_uncached();
            const OcelotKernelTable* resolved = nullptr;
            ocelot_status_t resolved_st = OCELOT_OK;
            if (env_req != OCELOT_ISA_AUTO) {
                resolved = try_get_compiled_isa_unlocked(env_req, false);
                if (!resolved) resolved_st = OCELOT_UNSUPPORTED_ISA;
            } else {
                static const ocelot_isa_t kOrder[] = {
                    OCELOT_ISA_AVX512_GFNI_VAES, OCELOT_ISA_AVX512,
                    OCELOT_ISA_AVX2_GFNI, OCELOT_ISA_AVX2, OCELOT_ISA_SSSE3,
                    OCELOT_ISA_NEON_PMULL, OCELOT_ISA_NEON_V80,
                    OCELOT_ISA_WASM_SIMD128, OCELOT_ISA_SCALAR
                };
                for (ocelot_isa_t cand : kOrder) {
                    resolved = try_get_compiled_isa_unlocked(cand, false);
                    if (resolved) break;
                }
            }
            if (status_out) *status_out = resolved_st;
            return resolved;
        }
        acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
        st_cached = __atomic_load_n(&g_auto_status_cache, __ATOMIC_RELAXED);
        if ((st_cached & 0x100u) == 0u) {
            const ocelot_isa_t env_req = parse_env_isa_locked();
            const OcelotKernelTable* resolved = nullptr;
            ocelot_status_t resolved_st = OCELOT_OK;

            if (env_req != OCELOT_ISA_AUTO) {
                if (env_req < OCELOT_ISA_SCALAR || env_req > OCELOT_ISA_WASM_SIMD128) {
                    resolved_st = OCELOT_UNSUPPORTED_ISA;
                } else {
                    resolved = try_get_compiled_isa_unlocked(env_req, true);
                    if (!resolved) resolved_st = OCELOT_UNSUPPORTED_ISA;
                }
            } else {
                static constexpr ocelot_isa_t kOrder[] = {
                    OCELOT_ISA_AVX512_GFNI_VAES,
                    OCELOT_ISA_AVX512,
                    OCELOT_ISA_AVX2_GFNI,
                    OCELOT_ISA_AVX2,
                    OCELOT_ISA_SSSE3,
                    OCELOT_ISA_NEON_PMULL,
                    OCELOT_ISA_NEON_V80,
                    OCELOT_ISA_WASM_SIMD128,
                    OCELOT_ISA_SCALAR
                };
                for (ocelot_isa_t cand : kOrder) {
                    resolved = try_get_compiled_isa_unlocked(cand, true);
                    if (resolved) break;
                }
                if (!resolved) resolved = ocelot_get_kernels_scalar();
            }

            __atomic_store_n(&g_auto_kt_cache, resolved, __ATOMIC_RELAXED);
            st_cached = 0x100u | static_cast<uint32_t>(resolved_st);
            __atomic_store_n(&g_auto_status_cache, st_cached, __ATOMIC_RELEASE);
        }
        const OcelotKernelTable* out_kt = __atomic_load_n(&g_auto_kt_cache, __ATOMIC_RELAXED);
        release_epoch_spinlock(&g_dispatch_lock_epoch);
        if (status_out) *status_out = static_cast<ocelot_status_t>(st_cached & 0xFFu);
        return out_kt;
    }

    if (isa_override < OCELOT_ISA_SCALAR || isa_override > OCELOT_ISA_WASM_SIMD128) {
        if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
        return nullptr;
    }
    const OcelotKernelTable* kt = try_get_compiled_isa_unlocked(isa_override, false);
    if (!kt) {
        if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
        return nullptr;
    }
    if (status_out) *status_out = OCELOT_OK;
    return kt;
}


#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
static const OcelotKernelTable* get_pure_ssse3_sync_kernels() noexcept {
    const uint32_t caps = detect_x86_caps_once();
    return ((caps & kCapSsse3Only) != 0u) ? ocelot_get_sync_kernels_ssse3_pure() : nullptr;
}
#endif

const OcelotKernelTable* ocelot_resolve_sync_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out) noexcept {
    ocelot_status_t st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_kernels(isa_override, &st);
#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
    if (!kt && isa_override == OCELOT_ISA_SSSE3) {
        const OcelotKernelTable* skt = get_pure_ssse3_sync_kernels();
        if (skt) {
            if (status_out) *status_out = OCELOT_OK;
            return skt;
        }
    } else if (isa_override == OCELOT_ISA_AUTO && (!kt || kt->isa_id == OCELOT_ISA_SCALAR)) {
        /* Fast path above avoids spinlock whenever `kt` resolved to any SIMD ISA (>= SSSE3+PCLMUL/AVX2/AVX512) */
        uint64_t cur_epoch = 0ULL;
        ocelot_isa_t env_req = OCELOT_ISA_AUTO;
        if (try_current_fork_epoch(cur_epoch)) {
            acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
            env_req = parse_env_isa_locked();
            release_epoch_spinlock(&g_dispatch_lock_epoch);
        } else {
            env_req = parse_env_isa_uncached();
        }
        if (!kt && env_req == OCELOT_ISA_SSSE3) {
            const OcelotKernelTable* skt = get_pure_ssse3_sync_kernels();
            if (skt) {
                if (status_out) *status_out = OCELOT_OK;
                return skt;
            }
        } else if (env_req == OCELOT_ISA_AUTO && kt && kt->isa_id == OCELOT_ISA_SCALAR) {
            const OcelotKernelTable* skt = get_pure_ssse3_sync_kernels();
            if (skt) {
                if (status_out) *status_out = OCELOT_OK;
                return skt;
            }
        }
    }
#endif
    if (status_out) *status_out = st;
    return kt;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
