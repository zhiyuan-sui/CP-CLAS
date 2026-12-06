
#include "stdio.h"
#include "pbc.h"
#include "gmp.h"
#include "time.h"
#include "string.h"
#include "openssl/evp.h"
#include <stdlib.h>

#define MAX_EV 40

/* ---------------- 数据结构 ---------------- */
typedef struct {
    element_t IDi;      /* 身份 ID_i                     */
    element_t Qi;       /* Q_i = H0(ID_i)                */
    element_t Di;       /* 部分私钥 D_i = s·Q_i          */
    element_t xi;       /* 秘密值 x_i ∈ Z_q*             */
    element_t Xi;       /* 公钥 X_i = x_i·P              */
    element_t Ri;       /* 签名随机点 R_i = r_i·P        */
    char      Ti[64];   /* 时间戳 T_i                    */
} Vehicle;

/* ================================================================
 *  哈希函数  {0,1}* -> G1     （论文中的 H0, H1, H2）
 * ================================================================ */
static int hash_to_G1(element_t out, const char *label,
                      const char *mi, const char *Ti,
                      element_t IDi, element_t Xi, element_t Ri)
{
    unsigned char buf[4096];
    int pos = 0;

    /* 拼接: 域标签 || m_i || T_i || ID_i || X_i || R_i */
    memcpy(buf + pos, label, strlen(label));   pos += (int)strlen(label);
    if (mi)  { memcpy(buf + pos, mi, strlen(mi)); pos += (int)strlen(mi); }
    if (Ti)  { memcpy(buf + pos, Ti, strlen(Ti)); pos += (int)strlen(Ti); }
    if (IDi) pos += element_to_bytes(buf + pos, IDi);
    if (Xi)  pos += element_to_bytes(buf + pos, Xi);
    if (Ri)  pos += element_to_bytes(buf + pos, Ri);

    element_from_hash(out, buf, pos);
    return 0;
}

/* H0(ID_i) */
int H_0(element_t out, element_t IDi)
{
    return hash_to_G1(out, "H0|", NULL, NULL, IDi, NULL, NULL);
}

/* h_i = H1(m_i, T_i, ID_i, X_i, R_i) */
int H_1(element_t out, const char *mi, const char *Ti,
        element_t IDi, element_t Xi, element_t Ri)
{
    return hash_to_G1(out, "H1|", mi, Ti, IDi, Xi, Ri);
}

/* g_i = H2(m_i, T_i, ID_i, X_i, R_i) */
int H_2(element_t out, const char *mi, const char *Ti,
        element_t IDi, element_t Xi, element_t Ri)
{
    return hash_to_G1(out, "H2|", mi, Ti, IDi, Xi, Ri);
}

/* ================================================================
 *  1) Setup:  (P, P_pub = sP),  s ∈ Z_q*
 * ================================================================ */
void Setup(element_t P, element_t P_pub, element_t s, pairing_t pairing)
{
    element_random(P);                 /* G1 生成元            */
    element_random(s);                 /* 主私钥 s             */
    element_mul_zn(P_pub, P, s);       /* P_pub = s·P          */
}

/* ================================================================
 *  2) Extract:  Q_i = H0(ID_i),  D_i = s·Q_i
 * ================================================================ */
void Extraction(element_t Qi, element_t Di, element_t IDi,
                element_t s, pairing_t pairing)
{
    H_0(Qi, IDi);
    element_mul_zn(Di, Qi, s);
}

/* ================================================================
 *  3)4) Secret-Value / Public-Key:  x_i ∈ Z_q*,  X_i = x_i·P
 * ================================================================ */
void Keygeneration(element_t xi, element_t Xi, element_t P, pairing_t pairing)
{
    element_random(xi);
    element_mul_zn(Xi, P, xi);
}

/* ================================================================
 *  5) Sign:
 *     r_i ∈ Z_q*,  R_i = r_i·P
 *     h_i = H1(...), g_i = H2(...)
 *     τ_i = D_i + x_i·h_i + r_i·g_i
 * ================================================================ */
void sign(element_t tau_i, element_t Ri,
          element_t IDi, element_t Di, element_t xi, element_t Xi,
          element_t P, const char *mi, const char *Ti, pairing_t pairing)
{
    element_t ri, hi, gi, t1, t2;

    element_init_Zr(ri, pairing);
    element_init_G1(hi, pairing);
    element_init_G1(gi, pairing);
    element_init_G1(t1, pairing);
    element_init_G1(t2, pairing);

    element_random(ri);
    element_mul_zn(Ri, P, ri);                 /* R_i = r_i·P          */
    H_1(hi, mi, Ti, IDi, Xi, Ri);              /* h_i                  */
    H_2(gi, mi, Ti, IDi, Xi, Ri);              /* g_i                  */

    element_mul_zn(t1, hi, xi);                /* x_i·h_i              */
    element_mul_zn(t2, gi, ri);                /* r_i·g_i              */
    element_add(tau_i, Di, t1);                /* τ_i = D_i + x_i h_i  */
    element_add(tau_i, tau_i, t2);             /*         + r_i g_i    */

    element_clear(ri);
    element_clear(hi);
    element_clear(gi);
    element_clear(t1);
    element_clear(t2);
}

/* ================================================================
 *  单签名验证:  e(τ_i, P) = e(P_pub, Q_i)·e(X_i, h_i)·e(R_i, g_i)
 * ================================================================ */
int verify(pairing_t pairing, element_t tau_i, element_t Ri,
           element_t IDi, element_t Xi, element_t P, element_t P_pub,
           const char *mi, const char *Ti)
{
    int result = 0;
    element_t Qi, hi, gi;
    element_t eL, e1, e2, e3, eR;

    element_init_G1(Qi, pairing);
    element_init_G1(hi, pairing);
    element_init_G1(gi, pairing);
    element_init_GT(eL, pairing);
    element_init_GT(eR, pairing);
    element_init_GT(e1, pairing);
    element_init_GT(e2, pairing);
    element_init_GT(e3, pairing);

    H_0(Qi, IDi);
    H_1(hi, mi, Ti, IDi, Xi, Ri);
    H_2(gi, mi, Ti, IDi, Xi, Ri);

    pairing_apply(eL, tau_i, P, pairing);      /* e(τ_i, P)        */
    pairing_apply(e1, P_pub, Qi, pairing);     /* e(P_pub, Q_i)    */
    pairing_apply(e2, Xi, hi, pairing);        /* e(X_i, h_i)      */
    pairing_apply(e3, Ri, gi, pairing);        /* e(R_i, g_i)      */

    element_mul(eR, e1, e2);
    element_mul(eR, eR, e3);

    result = (element_cmp(eL, eR) == 0) ? 1 : 0;

    element_clear(Qi); element_clear(hi); element_clear(gi);
    element_clear(eL); element_clear(eR);
    element_clear(e1); element_clear(e2); element_clear(e3);

    return result;
}

/* ================================================================
 *  7) Aggregate-Verify
 *     τ = Σ τ_i, 签名 (R_1..R_n, τ)
 *
 *     e(τ, P) = e(P_pub, Σ Q_i) · Π e(X_i, h_i) · Π e(R_i, g_i)
 *
 *     
 * ================================================================ */
int aggregate_verify(pairing_t pairing,
                     Vehicle vehicles[MAX_EV],
                     element_t S,             /* τ = Σ τ_i          */
                     const char **m,
                     element_t P,
                     element_t P_pub,
                     const int q)
{
    int result = 0;
    int i;

    if (q <= 0 || q > MAX_EV) return 0;
    if (m == NULL) return 0;
    for (i = 0; i < q; i++)
        if (m[i] == NULL) return 0;

    element_t Q_agg, IDi, hi, gi;
    element_t eL, eR, e1, e2, e3;

    element_init_G1(Q_agg, pairing);
    element_init_G1(IDi, pairing);
    element_init_G1(hi, pairing);
    element_init_G1(gi, pairing);
    element_init_GT(eL, pairing);
    element_init_GT(eR, pairing);
    element_init_GT(e1, pairing);
    element_init_GT(e2, pairing);
    element_init_GT(e3, pairing);

    element_set0(Q_agg);            /* G1 是加法群，单位元为 0 */
    element_set1(eR);               /* GT 是乘法群，单位元为 1 */

    /* ---- e(P_pub, ΣQ_i) ---- */
    for (i = 0; i < q; i++) {
        element_set(IDi, vehicles[i].IDi);
        H_0(hi, IDi);
        element_add(Q_agg, Q_agg, hi);      /* 复用 hi 暂存 Q_i */
    }
    pairing_apply(e1, P_pub, Q_agg, pairing);
    element_mul(eR, eR, e1);

    /* ---- Π e(X_i, h_i) · Π e(R_i, g_i) ---- */
    for (i = 0; i < q; i++) {
        element_set(IDi, vehicles[i].IDi);

        H_1(hi, m[i], vehicles[i].Ti, IDi, vehicles[i].Xi, vehicles[i].Ri);
        H_2(gi, m[i], vehicles[i].Ti, IDi, vehicles[i].Xi, vehicles[i].Ri);

        pairing_apply(e2, vehicles[i].Xi, hi, pairing);
        pairing_apply(e3, vehicles[i].Ri, gi, pairing);

        element_mul(eR, eR, e2);
        element_mul(eR, eR, e3);
    }

    /* ---- e(τ, P) ?= 右式 ---- */
    pairing_apply(eL, S, P, pairing);
    result = (element_cmp(eL, eR) == 0) ? 1 : 0;

    element_clear(Q_agg); element_clear(IDi);
    element_clear(hi);    element_clear(gi);
    element_clear(eL);    element_clear(eR);
    element_clear(e1);    element_clear(e2); element_clear(e3);

    return result;
}

/* ================================================================
 *  测试 / 计时
 * ================================================================ */
int main(void)
{
    Vehicle V[MAX_EV];
    pairing_t pairing;
    pbc_param_t param;
    struct timespec a, b;
    double dt;
    int i, q, ok;

    const char *msgs[MAX_EV] = {
        "model 1",  "model 2",  "model 3",  "model 4",  "model 5",
        "model 6",  "model 7",  "model 8",  "model 9",  "model 10",
        "model 11", "model 12", "model 13", "model 14", "model 15",
        "model 16", "model 17", "model 18", "model 19", "model 20",
        "model 21", "model 22", "model 23", "model 24", "model 25",
        "model 26", "model 27", "model 28", "model 29", "model 30",
        "model 31", "model 32", "model 33", "model 34", "model 35",
        "model 36", "model 37", "model 38", "model 39", "model 40"
    };

    pbc_param_init_a_gen(param, 256, 1536);
    pairing_init_pbc_param(pairing, param);

    element_t P, P_pub, s, S, si[MAX_EV];
    element_init_G1(P, pairing);
    element_init_G1(P_pub, pairing);
    element_init_Zr(s, pairing);
    element_init_G1(S, pairing);

    for (i = 0; i < MAX_EV; i++) {
        element_init_G1(V[i].IDi, pairing);
        element_init_G1(V[i].Qi, pairing);
        element_init_G1(V[i].Di, pairing);
        element_init_Zr(V[i].xi, pairing);
        element_init_G1(V[i].Xi, pairing);
        element_init_G1(V[i].Ri, pairing);
        element_init_G1(si[i], pairing);
        element_random(V[i].IDi);                       /* 每个 EV 一个身份 */
        sprintf(V[i].Ti, "2026-12-01 10:%02d", i);      /* 每条签名一个时间戳 */
    }

    /* ---- 1) Setup ---- */
    clock_gettime(CLOCK_MONOTONIC, &a);
    Setup(P, P_pub, s, pairing);
    clock_gettime(CLOCK_MONOTONIC, &b);
    dt = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    printf("Setup                : %.6f s\n", dt);

    /* ---- 2) Extract ---- */
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (i = 0; i < MAX_EV; i++)
        Extraction(V[i].Qi, V[i].Di, V[i].IDi, s, pairing);
    clock_gettime(CLOCK_MONOTONIC, &b);
    dt = ((b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9) / MAX_EV;
    printf("Extract (per EV)     : %.6f s\n", dt);

    /* ---- 3)4) 秘钥生成 ---- */
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (i = 0; i < MAX_EV; i++)
        Keygeneration(V[i].xi, V[i].Xi, P, pairing);
    clock_gettime(CLOCK_MONOTONIC, &b);
    dt = ((b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9) / MAX_EV;
    printf("KeyGen   (per EV)    : %.6f s\n", dt);

    /* ---- 5) Sign ---- */
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (i = 0; i < MAX_EV; i++)
        sign(si[i], V[i].Ri, V[i].IDi, V[i].Di, V[i].xi, V[i].Xi,
             P, msgs[i], V[i].Ti, pairing);
    clock_gettime(CLOCK_MONOTONIC, &b);
    dt = ((b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9) / MAX_EV;
    printf("Sign     (per EV)    : %.6f s\n\n", dt);

    /* ---- 单签名验证抽查 ---- */
    ok = verify(pairing, si[0], V[0].Ri, V[0].IDi, V[0].Xi,
                P, P_pub, msgs[0], V[0].Ti);
    printf("single verify (i=0)  : %s\n\n", ok ? "VALID" : "INVALID");

    /* ---- 7) 聚合验证 2..40 ---- */
    printf("agg-verify, 2..%d signatures:\n", MAX_EV);
    for (q = 2; q <= MAX_EV; q++) {
        element_set0(S);
        for (i = 0; i < q; i++)
            element_add(S, S, si[i]);

        clock_gettime(CLOCK_MONOTONIC, &a);
        ok = aggregate_verify(pairing, V, S, msgs, P, P_pub, q);
        clock_gettime(CLOCK_MONOTONIC, &b);
        dt = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;

        printf("q=%2d  %.6f s  %s\n", q, dt, ok ? "VALID" : "INVALID");
    }

    /* ---- 清理 ---- */
    for (i = 0; i < MAX_EV; i++) {
        element_clear(V[i].IDi);
        element_clear(V[i].Qi);
        element_clear(V[i].Di);
        element_clear(V[i].xi);
        element_clear(V[i].Xi);
        element_clear(V[i].Ri);
        element_clear(si[i]);
    }
    element_clear(P);
    element_clear(P_pub);
    element_clear(s);
    element_clear(S);
    pairing_clear(pairing);
    pbc_param_clear(param);

    return 0;
}
