// H27 R47 — inert, synthetic malformed-IL fixture for the hidden-generic-argument question.
// Hand-written IL, no third-party code, no secrets. Assembled with the SERVED ilasm 10.0.16.
// Question: can the accepted hidden-generic-context `ldarg.0` be turned into a DISCLOSURE or
// MISCOMPILE (rather than the R46 crash/acceptance) by a non-test consumer?
//
// Pre-fix served JIT (10.0.16 / 11.0.1): impLoadArg tests ilArgNum >= info.compArgsCount, where
// compArgsCount INCLUDES the hidden generic-context argument. A 0-IL-argument static method on a
// generic type therefore accepts ldarg.0; compMapILargNum then steps past the hidden argument, so
// lclNum == compArgsCount == the FIRST LOCAL (or, with no locals, a slot outside the local table).
// The hidden context itself is never loaded. The fix (runtime #138657) tests compILargsCount and
// raises InvalidProgramException.
.assembly extern System.Runtime {}
.assembly h27r47_generic_ctx_probe {}

.class public auto ansi beforefieldinit H27R47.GenericCtxProbe
       extends [System.Runtime]System.Object
{
  // VALID control: one declared IL arg. ldarg.0 is the declared arg, not the hidden context.
  .method public hidebysig static int64 EchoControlled<T>(int64 'value') cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    ret
  }

  // MALFORMED: 0 IL-visible args on a shared-generic static method (hidden context argument).
  // ldarg.0 is out of range for the IL. If the accepted load aliases the first local, this
  // returns 0x1122334455667788 instead of throwing.
  .method public hidebysig static int64 LeakLocal<T>() cil managed noinlining
  {
    .locals init (int64 V_0)
    .maxstack 1
    ldc.i8 0x1122334455667788
    stloc.0
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: no locals at all, so lclNum 1 is outside the method's local table. Measures
  // whether an accepted load of an out-of-table slot is a value, a managed exception, or a crash.
  .method public hidebysig static int64 LeakNoLocal<T>() cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: two locals. If the mapping lands on local 0 (not local 1), this returns the
  // first local's value 0x1111000000000001 — a deterministic wrong-variable read, not a pointer.
  .method public hidebysig static int64 LeakTwoLocals<T>() cil managed noinlining
  {
    .locals init (int64 V_0, int64 V_1)
    .maxstack 1
    ldc.i8 0x1111000000000001
    stloc.0
    ldc.i8 0x2222000000000002
    stloc.1
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: attempt to use the accepted load as a managed reference (type-confusion probe).
  // The importer should reject a native-int stack value for an object return; if it does not,
  // the driver records the observed consequence (value, exception or crash).
  .method public hidebysig static object UseAsRef<T>() cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    ret
  }
}
