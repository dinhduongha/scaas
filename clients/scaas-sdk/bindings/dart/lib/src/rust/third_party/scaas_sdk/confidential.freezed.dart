// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'confidential.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$PqzAnonNoteId {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzAnonNoteId()';
}


}

/// @nodoc
class $PqzAnonNoteIdCopyWith<$Res>  {
$PqzAnonNoteIdCopyWith(PqzAnonNoteId _, $Res Function(PqzAnonNoteId) __);
}


/// Adds pattern-matching-related methods to [PqzAnonNoteId].
extension PqzAnonNoteIdPatterns on PqzAnonNoteId {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzAnonNoteId_Deposit value)?  deposit,TResult Function( PqzAnonNoteId_Leaf value)?  leaf,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzAnonNoteId_Deposit value)  deposit,required TResult Function( PqzAnonNoteId_Leaf value)  leaf,}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit():
return deposit(_that);case PqzAnonNoteId_Leaf():
return leaf(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzAnonNoteId_Deposit value)?  deposit,TResult? Function( PqzAnonNoteId_Leaf value)?  leaf,}){
final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt depositNo)?  deposit,TResult Function( int index)?  leaf,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that.index);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt depositNo)  deposit,required TResult Function( int index)  leaf,}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit():
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf():
return leaf(_that.index);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt depositNo)?  deposit,TResult? Function( int index)?  leaf,}) {final _that = this;
switch (_that) {
case PqzAnonNoteId_Deposit() when deposit != null:
return deposit(_that.depositNo);case PqzAnonNoteId_Leaf() when leaf != null:
return leaf(_that.index);case _:
  return null;

}
}

}

/// @nodoc


class PqzAnonNoteId_Deposit extends PqzAnonNoteId {
  const PqzAnonNoteId_Deposit({required this.depositNo}): super._();
  

 final  BigInt depositNo;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonNoteId_DepositCopyWith<PqzAnonNoteId_Deposit> get copyWith => _$PqzAnonNoteId_DepositCopyWithImpl<PqzAnonNoteId_Deposit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId_Deposit&&(identical(other.depositNo, depositNo) || other.depositNo == depositNo));
}


@override
int get hashCode {
    return Object.hash(runtimeType,depositNo);
}

@override
String toString() {
    return 'PqzAnonNoteId.deposit(depositNo: $depositNo)';
}


}

/// @nodoc
abstract mixin class $PqzAnonNoteId_DepositCopyWith<$Res> implements $PqzAnonNoteIdCopyWith<$Res> {
  factory $PqzAnonNoteId_DepositCopyWith(PqzAnonNoteId_Deposit value, $Res Function(PqzAnonNoteId_Deposit) _then) = _$PqzAnonNoteId_DepositCopyWithImpl;
@useResult
$Res call({
 BigInt depositNo
});




}
/// @nodoc
class _$PqzAnonNoteId_DepositCopyWithImpl<$Res>
    implements $PqzAnonNoteId_DepositCopyWith<$Res> {
  _$PqzAnonNoteId_DepositCopyWithImpl(this._self, this._then);

  final PqzAnonNoteId_Deposit _self;
  final $Res Function(PqzAnonNoteId_Deposit) _then;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? depositNo = null,}) {
  return _then(PqzAnonNoteId_Deposit(
depositNo: null == depositNo ? _self.depositNo : depositNo // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class PqzAnonNoteId_Leaf extends PqzAnonNoteId {
  const PqzAnonNoteId_Leaf({required this.index}): super._();
  

 final  int index;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzAnonNoteId_LeafCopyWith<PqzAnonNoteId_Leaf> get copyWith => _$PqzAnonNoteId_LeafCopyWithImpl<PqzAnonNoteId_Leaf>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzAnonNoteId_Leaf&&(identical(other.index, index) || other.index == index));
}


@override
int get hashCode {
    return Object.hash(runtimeType,index);
}

@override
String toString() {
    return 'PqzAnonNoteId.leaf(index: $index)';
}


}

/// @nodoc
abstract mixin class $PqzAnonNoteId_LeafCopyWith<$Res> implements $PqzAnonNoteIdCopyWith<$Res> {
  factory $PqzAnonNoteId_LeafCopyWith(PqzAnonNoteId_Leaf value, $Res Function(PqzAnonNoteId_Leaf) _then) = _$PqzAnonNoteId_LeafCopyWithImpl;
@useResult
$Res call({
 int index
});




}
/// @nodoc
class _$PqzAnonNoteId_LeafCopyWithImpl<$Res>
    implements $PqzAnonNoteId_LeafCopyWith<$Res> {
  _$PqzAnonNoteId_LeafCopyWithImpl(this._self, this._then);

  final PqzAnonNoteId_Leaf _self;
  final $Res Function(PqzAnonNoteId_Leaf) _then;

/// Create a copy of PqzAnonNoteId
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? index = null,}) {
  return _then(PqzAnonNoteId_Leaf(
index: null == index ? _self.index : index // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc
mixin _$PqzReceivedFrom {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzReceivedFrom()';
}


}

/// @nodoc
class $PqzReceivedFromCopyWith<$Res>  {
$PqzReceivedFromCopyWith(PqzReceivedFrom _, $Res Function(PqzReceivedFrom) __);
}


/// Adds pattern-matching-related methods to [PqzReceivedFrom].
extension PqzReceivedFromPatterns on PqzReceivedFrom {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzReceivedFrom_Shield value)?  shield,TResult Function( PqzReceivedFrom_Transfer value)?  transfer,TResult Function( PqzReceivedFrom_Pool value)?  pool,TResult Function( PqzReceivedFrom_Unresolved value)?  unresolved,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzReceivedFrom_Shield value)  shield,required TResult Function( PqzReceivedFrom_Transfer value)  transfer,required TResult Function( PqzReceivedFrom_Pool value)  pool,required TResult Function( PqzReceivedFrom_Unresolved value)  unresolved,}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield():
return shield(_that);case PqzReceivedFrom_Transfer():
return transfer(_that);case PqzReceivedFrom_Pool():
return pool(_that);case PqzReceivedFrom_Unresolved():
return unresolved(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzReceivedFrom_Shield value)?  shield,TResult? Function( PqzReceivedFrom_Transfer value)?  transfer,TResult? Function( PqzReceivedFrom_Pool value)?  pool,TResult? Function( PqzReceivedFrom_Unresolved value)?  unresolved,}){
final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( List<PqzShieldPayer> payers,  int total)?  shield,TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)?  transfer,TResult Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)?  pool,TResult Function( String blob)?  unresolved,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.blob);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( List<PqzShieldPayer> payers,  int total)  shield,required TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)  transfer,required TResult Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)  pool,required TResult Function( String blob)  unresolved,}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield():
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer():
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool():
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved():
return unresolved(_that.blob);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( List<PqzShieldPayer> payers,  int total)?  shield,TResult? Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  PqzReceivedTax? tax)?  transfer,TResult? Function( String entryRef,  String nullifier,  PqzReceivedTax? tax)?  pool,TResult? Function( String blob)?  unresolved,}) {final _that = this;
switch (_that) {
case PqzReceivedFrom_Shield() when shield != null:
return shield(_that.payers,_that.total);case PqzReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.tax);case PqzReceivedFrom_Pool() when pool != null:
return pool(_that.entryRef,_that.nullifier,_that.tax);case PqzReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.blob);case _:
  return null;

}
}

}

/// @nodoc


class PqzReceivedFrom_Shield extends PqzReceivedFrom {
  const PqzReceivedFrom_Shield({required  List<PqzShieldPayer> payers, required this.total}): _payers = payers,super._();
  

 final  List<PqzShieldPayer> _payers;
 List<PqzShieldPayer> get payers {
  if (_payers is EqualUnmodifiableListView) return _payers;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_payers);
}

 final  int total;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_ShieldCopyWith<PqzReceivedFrom_Shield> get copyWith => _$PqzReceivedFrom_ShieldCopyWithImpl<PqzReceivedFrom_Shield>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Shield&&const DeepCollectionEquality().equals(other.payers, _payers)&&(identical(other.total, total) || other.total == total));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_payers),total);
}

@override
String toString() {
    return 'PqzReceivedFrom.shield(payers: $payers, total: $total)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_ShieldCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_ShieldCopyWith(PqzReceivedFrom_Shield value, $Res Function(PqzReceivedFrom_Shield) _then) = _$PqzReceivedFrom_ShieldCopyWithImpl;
@useResult
$Res call({
 List<PqzShieldPayer> payers, int total
});




}
/// @nodoc
class _$PqzReceivedFrom_ShieldCopyWithImpl<$Res>
    implements $PqzReceivedFrom_ShieldCopyWith<$Res> {
  _$PqzReceivedFrom_ShieldCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Shield _self;
  final $Res Function(PqzReceivedFrom_Shield) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payers = null,Object? total = null,}) {
  return _then(PqzReceivedFrom_Shield(
payers: null == payers ? _self._payers : payers // ignore: cast_nullable_to_non_nullable
as List<PqzShieldPayer>,total: null == total ? _self.total : total // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Transfer extends PqzReceivedFrom {
  const PqzReceivedFrom_Transfer({required this.entryRef, required this.fromUa, required this.sendCounter, required this.leg, this.tax}): super._();
  

 final  String entryRef;
 final  String fromUa;
 final  BigInt sendCounter;
 final  int leg;
 final  PqzReceivedTax? tax;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_TransferCopyWith<PqzReceivedFrom_Transfer> get copyWith => _$PqzReceivedFrom_TransferCopyWithImpl<PqzReceivedFrom_Transfer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Transfer&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.fromUa, fromUa) || other.fromUa == fromUa)&&(identical(other.sendCounter, sendCounter) || other.sendCounter == sendCounter)&&(identical(other.leg, leg) || other.leg == leg)&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,fromUa,sendCounter,leg,tax);
}

@override
String toString() {
    return 'PqzReceivedFrom.transfer(entryRef: $entryRef, fromUa: $fromUa, sendCounter: $sendCounter, leg: $leg, tax: $tax)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_TransferCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_TransferCopyWith(PqzReceivedFrom_Transfer value, $Res Function(PqzReceivedFrom_Transfer) _then) = _$PqzReceivedFrom_TransferCopyWithImpl;
@useResult
$Res call({
 String entryRef, String fromUa, BigInt sendCounter, int leg, PqzReceivedTax? tax
});




}
/// @nodoc
class _$PqzReceivedFrom_TransferCopyWithImpl<$Res>
    implements $PqzReceivedFrom_TransferCopyWith<$Res> {
  _$PqzReceivedFrom_TransferCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Transfer _self;
  final $Res Function(PqzReceivedFrom_Transfer) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? fromUa = null,Object? sendCounter = null,Object? leg = null,Object? tax = freezed,}) {
  return _then(PqzReceivedFrom_Transfer(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,fromUa: null == fromUa ? _self.fromUa : fromUa // ignore: cast_nullable_to_non_nullable
as String,sendCounter: null == sendCounter ? _self.sendCounter : sendCounter // ignore: cast_nullable_to_non_nullable
as BigInt,leg: null == leg ? _self.leg : leg // ignore: cast_nullable_to_non_nullable
as int,tax: freezed == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as PqzReceivedTax?,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Pool extends PqzReceivedFrom {
  const PqzReceivedFrom_Pool({required this.entryRef, required this.nullifier, this.tax}): super._();
  

 final  String entryRef;
 final  String nullifier;
 final  PqzReceivedTax? tax;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_PoolCopyWith<PqzReceivedFrom_Pool> get copyWith => _$PqzReceivedFrom_PoolCopyWithImpl<PqzReceivedFrom_Pool>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Pool&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,nullifier,tax);
}

@override
String toString() {
    return 'PqzReceivedFrom.pool(entryRef: $entryRef, nullifier: $nullifier, tax: $tax)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_PoolCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_PoolCopyWith(PqzReceivedFrom_Pool value, $Res Function(PqzReceivedFrom_Pool) _then) = _$PqzReceivedFrom_PoolCopyWithImpl;
@useResult
$Res call({
 String entryRef, String nullifier, PqzReceivedTax? tax
});




}
/// @nodoc
class _$PqzReceivedFrom_PoolCopyWithImpl<$Res>
    implements $PqzReceivedFrom_PoolCopyWith<$Res> {
  _$PqzReceivedFrom_PoolCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Pool _self;
  final $Res Function(PqzReceivedFrom_Pool) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? nullifier = null,Object? tax = freezed,}) {
  return _then(PqzReceivedFrom_Pool(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,tax: freezed == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as PqzReceivedTax?,
  ));
}


}

/// @nodoc


class PqzReceivedFrom_Unresolved extends PqzReceivedFrom {
  const PqzReceivedFrom_Unresolved({required this.blob}): super._();
  

 final  String blob;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzReceivedFrom_UnresolvedCopyWith<PqzReceivedFrom_Unresolved> get copyWith => _$PqzReceivedFrom_UnresolvedCopyWithImpl<PqzReceivedFrom_Unresolved>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzReceivedFrom_Unresolved&&(identical(other.blob, blob) || other.blob == blob));
}


@override
int get hashCode {
    return Object.hash(runtimeType,blob);
}

@override
String toString() {
    return 'PqzReceivedFrom.unresolved(blob: $blob)';
}


}

/// @nodoc
abstract mixin class $PqzReceivedFrom_UnresolvedCopyWith<$Res> implements $PqzReceivedFromCopyWith<$Res> {
  factory $PqzReceivedFrom_UnresolvedCopyWith(PqzReceivedFrom_Unresolved value, $Res Function(PqzReceivedFrom_Unresolved) _then) = _$PqzReceivedFrom_UnresolvedCopyWithImpl;
@useResult
$Res call({
 String blob
});




}
/// @nodoc
class _$PqzReceivedFrom_UnresolvedCopyWithImpl<$Res>
    implements $PqzReceivedFrom_UnresolvedCopyWith<$Res> {
  _$PqzReceivedFrom_UnresolvedCopyWithImpl(this._self, this._then);

  final PqzReceivedFrom_Unresolved _self;
  final $Res Function(PqzReceivedFrom_Unresolved) _then;

/// Create a copy of PqzReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? blob = null,}) {
  return _then(PqzReceivedFrom_Unresolved(
blob: null == blob ? _self.blob : blob // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PqzTaxPay {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PqzTaxPay()';
}


}

/// @nodoc
class $PqzTaxPayCopyWith<$Res>  {
$PqzTaxPayCopyWith(PqzTaxPay _, $Res Function(PqzTaxPay) __);
}


/// Adds pattern-matching-related methods to [PqzTaxPay].
extension PqzTaxPayPatterns on PqzTaxPay {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PqzTaxPay_Amounts value)?  amounts,TResult Function( PqzTaxPay_Invoice value)?  invoice,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PqzTaxPay_Amounts value)  amounts,required TResult Function( PqzTaxPay_Invoice value)  invoice,}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts():
return amounts(_that);case PqzTaxPay_Invoice():
return invoice(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PqzTaxPay_Amounts value)?  amounts,TResult? Function( PqzTaxPay_Invoice value)?  invoice,}){
final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payee,  String net,  String tax,  int class_)  amounts,required TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)  invoice,}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts():
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice():
return invoice(_that.invoice,_that.choice);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult? Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,}) {final _that = this;
switch (_that) {
case PqzTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case PqzTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return null;

}
}

}

/// @nodoc


class PqzTaxPay_Amounts extends PqzTaxPay {
  const PqzTaxPay_Amounts({required this.payee, required this.net, required this.tax, required this.class_}): super._();
  

 final  String payee;
 final  String net;
 final  String tax;
 final  int class_;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzTaxPay_AmountsCopyWith<PqzTaxPay_Amounts> get copyWith => _$PqzTaxPay_AmountsCopyWithImpl<PqzTaxPay_Amounts>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay_Amounts&&(identical(other.payee, payee) || other.payee == payee)&&(identical(other.net, net) || other.net == net)&&(identical(other.tax, tax) || other.tax == tax)&&(identical(other.class_, class_) || other.class_ == class_));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payee,net,tax,class_);
}

@override
String toString() {
    return 'PqzTaxPay.amounts(payee: $payee, net: $net, tax: $tax, class_: $class_)';
}


}

/// @nodoc
abstract mixin class $PqzTaxPay_AmountsCopyWith<$Res> implements $PqzTaxPayCopyWith<$Res> {
  factory $PqzTaxPay_AmountsCopyWith(PqzTaxPay_Amounts value, $Res Function(PqzTaxPay_Amounts) _then) = _$PqzTaxPay_AmountsCopyWithImpl;
@useResult
$Res call({
 String payee, String net, String tax, int class_
});




}
/// @nodoc
class _$PqzTaxPay_AmountsCopyWithImpl<$Res>
    implements $PqzTaxPay_AmountsCopyWith<$Res> {
  _$PqzTaxPay_AmountsCopyWithImpl(this._self, this._then);

  final PqzTaxPay_Amounts _self;
  final $Res Function(PqzTaxPay_Amounts) _then;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payee = null,Object? net = null,Object? tax = null,Object? class_ = null,}) {
  return _then(PqzTaxPay_Amounts(
payee: null == payee ? _self.payee : payee // ignore: cast_nullable_to_non_nullable
as String,net: null == net ? _self.net : net // ignore: cast_nullable_to_non_nullable
as String,tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as String,class_: null == class_ ? _self.class_ : class_ // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class PqzTaxPay_Invoice extends PqzTaxPay {
  const PqzTaxPay_Invoice({required this.invoice, required this.choice}): super._();
  

 final  IssuedInvoice invoice;
 final  InvoiceChoice choice;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PqzTaxPay_InvoiceCopyWith<PqzTaxPay_Invoice> get copyWith => _$PqzTaxPay_InvoiceCopyWithImpl<PqzTaxPay_Invoice>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PqzTaxPay_Invoice&&(identical(other.invoice, invoice) || other.invoice == invoice)&&(identical(other.choice, choice) || other.choice == choice));
}


@override
int get hashCode {
    return Object.hash(runtimeType,invoice,choice);
}

@override
String toString() {
    return 'PqzTaxPay.invoice(invoice: $invoice, choice: $choice)';
}


}

/// @nodoc
abstract mixin class $PqzTaxPay_InvoiceCopyWith<$Res> implements $PqzTaxPayCopyWith<$Res> {
  factory $PqzTaxPay_InvoiceCopyWith(PqzTaxPay_Invoice value, $Res Function(PqzTaxPay_Invoice) _then) = _$PqzTaxPay_InvoiceCopyWithImpl;
@useResult
$Res call({
 IssuedInvoice invoice, InvoiceChoice choice
});




}
/// @nodoc
class _$PqzTaxPay_InvoiceCopyWithImpl<$Res>
    implements $PqzTaxPay_InvoiceCopyWith<$Res> {
  _$PqzTaxPay_InvoiceCopyWithImpl(this._self, this._then);

  final PqzTaxPay_Invoice _self;
  final $Res Function(PqzTaxPay_Invoice) _then;

/// Create a copy of PqzTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? invoice = null,Object? choice = null,}) {
  return _then(PqzTaxPay_Invoice(
invoice: null == invoice ? _self.invoice : invoice // ignore: cast_nullable_to_non_nullable
as IssuedInvoice,choice: null == choice ? _self.choice : choice // ignore: cast_nullable_to_non_nullable
as InvoiceChoice,
  ));
}


}

/// @nodoc
mixin _$ZetherAuditLine {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditLine()';
}


}

/// @nodoc
class $ZetherAuditLineCopyWith<$Res>  {
$ZetherAuditLineCopyWith(ZetherAuditLine _, $Res Function(ZetherAuditLine) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditLine].
extension ZetherAuditLinePatterns on ZetherAuditLine {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditLine_Shared value)?  shared,TResult Function( ZetherAuditLine_Listed value)?  listed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that);case ZetherAuditLine_Listed() when listed != null:
return listed(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditLine_Shared value)  shared,required TResult Function( ZetherAuditLine_Listed value)  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared():
return shared(_that);case ZetherAuditLine_Listed():
return listed(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditLine_Shared value)?  shared,TResult? Function( ZetherAuditLine_Listed value)?  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that);case ZetherAuditLine_Listed() when listed != null:
return listed(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt epoch)?  shared,TResult Function()?  listed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that.epoch);case ZetherAuditLine_Listed() when listed != null:
return listed();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt epoch)  shared,required TResult Function()  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared():
return shared(_that.epoch);case ZetherAuditLine_Listed():
return listed();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt epoch)?  shared,TResult? Function()?  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditLine_Shared() when shared != null:
return shared(_that.epoch);case ZetherAuditLine_Listed() when listed != null:
return listed();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditLine_Shared extends ZetherAuditLine {
  const ZetherAuditLine_Shared({required this.epoch}): super._();
  

 final  BigInt epoch;

/// Create a copy of ZetherAuditLine
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditLine_SharedCopyWith<ZetherAuditLine_Shared> get copyWith => _$ZetherAuditLine_SharedCopyWithImpl<ZetherAuditLine_Shared>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine_Shared&&(identical(other.epoch, epoch) || other.epoch == epoch));
}


@override
int get hashCode {
    return Object.hash(runtimeType,epoch);
}

@override
String toString() {
    return 'ZetherAuditLine.shared(epoch: $epoch)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditLine_SharedCopyWith<$Res> implements $ZetherAuditLineCopyWith<$Res> {
  factory $ZetherAuditLine_SharedCopyWith(ZetherAuditLine_Shared value, $Res Function(ZetherAuditLine_Shared) _then) = _$ZetherAuditLine_SharedCopyWithImpl;
@useResult
$Res call({
 BigInt epoch
});




}
/// @nodoc
class _$ZetherAuditLine_SharedCopyWithImpl<$Res>
    implements $ZetherAuditLine_SharedCopyWith<$Res> {
  _$ZetherAuditLine_SharedCopyWithImpl(this._self, this._then);

  final ZetherAuditLine_Shared _self;
  final $Res Function(ZetherAuditLine_Shared) _then;

/// Create a copy of ZetherAuditLine
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? epoch = null,}) {
  return _then(ZetherAuditLine_Shared(
epoch: null == epoch ? _self.epoch : epoch // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class ZetherAuditLine_Listed extends ZetherAuditLine {
  const ZetherAuditLine_Listed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditLine_Listed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditLine.listed()';
}


}




/// @nodoc
mixin _$ZetherAuditPaid {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditPaid()';
}


}

/// @nodoc
class $ZetherAuditPaidCopyWith<$Res>  {
$ZetherAuditPaidCopyWith(ZetherAuditPaid _, $Res Function(ZetherAuditPaid) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditPaid].
extension ZetherAuditPaidPatterns on ZetherAuditPaid {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditPaid_Account value)?  account,TResult Function( ZetherAuditPaid_Pool value)?  pool,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that);case ZetherAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditPaid_Account value)  account,required TResult Function( ZetherAuditPaid_Pool value)  pool,}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account():
return account(_that);case ZetherAuditPaid_Pool():
return pool(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditPaid_Account value)?  account,TResult? Function( ZetherAuditPaid_Pool value)?  pool,}){
final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that);case ZetherAuditPaid_Pool() when pool != null:
return pool(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String ua)?  account,TResult Function()?  pool,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that.ua);case ZetherAuditPaid_Pool() when pool != null:
return pool();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String ua)  account,required TResult Function()  pool,}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account():
return account(_that.ua);case ZetherAuditPaid_Pool():
return pool();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String ua)?  account,TResult? Function()?  pool,}) {final _that = this;
switch (_that) {
case ZetherAuditPaid_Account() when account != null:
return account(_that.ua);case ZetherAuditPaid_Pool() when pool != null:
return pool();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditPaid_Account extends ZetherAuditPaid {
  const ZetherAuditPaid_Account({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of ZetherAuditPaid
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditPaid_AccountCopyWith<ZetherAuditPaid_Account> get copyWith => _$ZetherAuditPaid_AccountCopyWithImpl<ZetherAuditPaid_Account>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid_Account&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'ZetherAuditPaid.account(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditPaid_AccountCopyWith<$Res> implements $ZetherAuditPaidCopyWith<$Res> {
  factory $ZetherAuditPaid_AccountCopyWith(ZetherAuditPaid_Account value, $Res Function(ZetherAuditPaid_Account) _then) = _$ZetherAuditPaid_AccountCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$ZetherAuditPaid_AccountCopyWithImpl<$Res>
    implements $ZetherAuditPaid_AccountCopyWith<$Res> {
  _$ZetherAuditPaid_AccountCopyWithImpl(this._self, this._then);

  final ZetherAuditPaid_Account _self;
  final $Res Function(ZetherAuditPaid_Account) _then;

/// Create a copy of ZetherAuditPaid
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(ZetherAuditPaid_Account(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAuditPaid_Pool extends ZetherAuditPaid {
  const ZetherAuditPaid_Pool(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditPaid_Pool);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditPaid.pool()';
}


}




/// @nodoc
mixin _$ZetherAuditorOf {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf()';
}


}

/// @nodoc
class $ZetherAuditorOfCopyWith<$Res>  {
$ZetherAuditorOfCopyWith(ZetherAuditorOf _, $Res Function(ZetherAuditorOf) __);
}


/// Adds pattern-matching-related methods to [ZetherAuditorOf].
extension ZetherAuditorOfPatterns on ZetherAuditorOf {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAuditorOf_Sender value)?  sender,TResult Function( ZetherAuditorOf_Recipient value)?  recipient,TResult Function( ZetherAuditorOf_Listed value)?  listed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender(_that);case ZetherAuditorOf_Recipient() when recipient != null:
return recipient(_that);case ZetherAuditorOf_Listed() when listed != null:
return listed(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAuditorOf_Sender value)  sender,required TResult Function( ZetherAuditorOf_Recipient value)  recipient,required TResult Function( ZetherAuditorOf_Listed value)  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender():
return sender(_that);case ZetherAuditorOf_Recipient():
return recipient(_that);case ZetherAuditorOf_Listed():
return listed(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAuditorOf_Sender value)?  sender,TResult? Function( ZetherAuditorOf_Recipient value)?  recipient,TResult? Function( ZetherAuditorOf_Listed value)?  listed,}){
final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender(_that);case ZetherAuditorOf_Recipient() when recipient != null:
return recipient(_that);case ZetherAuditorOf_Listed() when listed != null:
return listed(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  sender,TResult Function()?  recipient,TResult Function( String ua)?  listed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender();case ZetherAuditorOf_Recipient() when recipient != null:
return recipient();case ZetherAuditorOf_Listed() when listed != null:
return listed(_that.ua);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  sender,required TResult Function()  recipient,required TResult Function( String ua)  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender():
return sender();case ZetherAuditorOf_Recipient():
return recipient();case ZetherAuditorOf_Listed():
return listed(_that.ua);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  sender,TResult? Function()?  recipient,TResult? Function( String ua)?  listed,}) {final _that = this;
switch (_that) {
case ZetherAuditorOf_Sender() when sender != null:
return sender();case ZetherAuditorOf_Recipient() when recipient != null:
return recipient();case ZetherAuditorOf_Listed() when listed != null:
return listed(_that.ua);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAuditorOf_Sender extends ZetherAuditorOf {
  const ZetherAuditorOf_Sender(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Sender);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf.sender()';
}


}




/// @nodoc


class ZetherAuditorOf_Recipient extends ZetherAuditorOf {
  const ZetherAuditorOf_Recipient(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Recipient);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAuditorOf.recipient()';
}


}




/// @nodoc


class ZetherAuditorOf_Listed extends ZetherAuditorOf {
  const ZetherAuditorOf_Listed({required this.ua}): super._();
  

 final  String ua;

/// Create a copy of ZetherAuditorOf
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAuditorOf_ListedCopyWith<ZetherAuditorOf_Listed> get copyWith => _$ZetherAuditorOf_ListedCopyWithImpl<ZetherAuditorOf_Listed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAuditorOf_Listed&&(identical(other.ua, ua) || other.ua == ua));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ua);
}

@override
String toString() {
    return 'ZetherAuditorOf.listed(ua: $ua)';
}


}

/// @nodoc
abstract mixin class $ZetherAuditorOf_ListedCopyWith<$Res> implements $ZetherAuditorOfCopyWith<$Res> {
  factory $ZetherAuditorOf_ListedCopyWith(ZetherAuditorOf_Listed value, $Res Function(ZetherAuditorOf_Listed) _then) = _$ZetherAuditorOf_ListedCopyWithImpl;
@useResult
$Res call({
 String ua
});




}
/// @nodoc
class _$ZetherAuditorOf_ListedCopyWithImpl<$Res>
    implements $ZetherAuditorOf_ListedCopyWith<$Res> {
  _$ZetherAuditorOf_ListedCopyWithImpl(this._self, this._then);

  final ZetherAuditorOf_Listed _self;
  final $Res Function(ZetherAuditorOf_Listed) _then;

/// Create a copy of ZetherAuditorOf
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ua = null,}) {
  return _then(ZetherAuditorOf_Listed(
ua: null == ua ? _self.ua : ua // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$ZetherReceivedFrom {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherReceivedFrom()';
}


}

/// @nodoc
class $ZetherReceivedFromCopyWith<$Res>  {
$ZetherReceivedFromCopyWith(ZetherReceivedFrom _, $Res Function(ZetherReceivedFrom) __);
}


/// Adds pattern-matching-related methods to [ZetherReceivedFrom].
extension ZetherReceivedFromPatterns on ZetherReceivedFrom {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherReceivedFrom_Shield value)?  shield,TResult Function( ZetherReceivedFrom_Transfer value)?  transfer,TResult Function( ZetherReceivedFrom_Pool value)?  pool,TResult Function( ZetherReceivedFrom_Ragequit value)?  ragequit,TResult Function( ZetherReceivedFrom_Unresolved value)?  unresolved,TResult Function( ZetherReceivedFrom_Unopened value)?  unopened,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherReceivedFrom_Shield value)  shield,required TResult Function( ZetherReceivedFrom_Transfer value)  transfer,required TResult Function( ZetherReceivedFrom_Pool value)  pool,required TResult Function( ZetherReceivedFrom_Ragequit value)  ragequit,required TResult Function( ZetherReceivedFrom_Unresolved value)  unresolved,required TResult Function( ZetherReceivedFrom_Unopened value)  unopened,}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield():
return shield(_that);case ZetherReceivedFrom_Transfer():
return transfer(_that);case ZetherReceivedFrom_Pool():
return pool(_that);case ZetherReceivedFrom_Ragequit():
return ragequit(_that);case ZetherReceivedFrom_Unresolved():
return unresolved(_that);case ZetherReceivedFrom_Unopened():
return unopened(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherReceivedFrom_Shield value)?  shield,TResult? Function( ZetherReceivedFrom_Transfer value)?  transfer,TResult? Function( ZetherReceivedFrom_Pool value)?  pool,TResult? Function( ZetherReceivedFrom_Ragequit value)?  ragequit,TResult? Function( ZetherReceivedFrom_Unresolved value)?  unresolved,TResult? Function( ZetherReceivedFrom_Unopened value)?  unopened,}){
final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payer,  BigInt block)?  shield,TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)?  transfer,TResult Function( String nullifier,  int kind,  int taxClass)?  pool,TResult Function( String nullifier,  int depositIndex,  String label)?  ragequit,TResult Function( String word,  bool both)?  unresolved,TResult Function()?  unopened,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payer,  BigInt block)  shield,required TResult Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)  transfer,required TResult Function( String nullifier,  int kind,  int taxClass)  pool,required TResult Function( String nullifier,  int depositIndex,  String label)  ragequit,required TResult Function( String word,  bool both)  unresolved,required TResult Function()  unopened,}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield():
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer():
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool():
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit():
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved():
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened():
return unopened();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payer,  BigInt block)?  shield,TResult? Function( String entryRef,  String fromUa,  BigInt sendCounter,  int leg,  int taxClass)?  transfer,TResult? Function( String nullifier,  int kind,  int taxClass)?  pool,TResult? Function( String nullifier,  int depositIndex,  String label)?  ragequit,TResult? Function( String word,  bool both)?  unresolved,TResult? Function()?  unopened,}) {final _that = this;
switch (_that) {
case ZetherReceivedFrom_Shield() when shield != null:
return shield(_that.payer,_that.block);case ZetherReceivedFrom_Transfer() when transfer != null:
return transfer(_that.entryRef,_that.fromUa,_that.sendCounter,_that.leg,_that.taxClass);case ZetherReceivedFrom_Pool() when pool != null:
return pool(_that.nullifier,_that.kind,_that.taxClass);case ZetherReceivedFrom_Ragequit() when ragequit != null:
return ragequit(_that.nullifier,_that.depositIndex,_that.label);case ZetherReceivedFrom_Unresolved() when unresolved != null:
return unresolved(_that.word,_that.both);case ZetherReceivedFrom_Unopened() when unopened != null:
return unopened();case _:
  return null;

}
}

}

/// @nodoc


class ZetherReceivedFrom_Shield extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Shield({required this.payer, required this.block}): super._();
  

 final  String payer;
 final  BigInt block;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_ShieldCopyWith<ZetherReceivedFrom_Shield> get copyWith => _$ZetherReceivedFrom_ShieldCopyWithImpl<ZetherReceivedFrom_Shield>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Shield&&(identical(other.payer, payer) || other.payer == payer)&&(identical(other.block, block) || other.block == block));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payer,block);
}

@override
String toString() {
    return 'ZetherReceivedFrom.shield(payer: $payer, block: $block)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_ShieldCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_ShieldCopyWith(ZetherReceivedFrom_Shield value, $Res Function(ZetherReceivedFrom_Shield) _then) = _$ZetherReceivedFrom_ShieldCopyWithImpl;
@useResult
$Res call({
 String payer, BigInt block
});




}
/// @nodoc
class _$ZetherReceivedFrom_ShieldCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_ShieldCopyWith<$Res> {
  _$ZetherReceivedFrom_ShieldCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Shield _self;
  final $Res Function(ZetherReceivedFrom_Shield) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payer = null,Object? block = null,}) {
  return _then(ZetherReceivedFrom_Shield(
payer: null == payer ? _self.payer : payer // ignore: cast_nullable_to_non_nullable
as String,block: null == block ? _self.block : block // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Transfer extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Transfer({required this.entryRef, required this.fromUa, required this.sendCounter, required this.leg, required this.taxClass}): super._();
  

 final  String entryRef;
 final  String fromUa;
 final  BigInt sendCounter;
 final  int leg;
 final  int taxClass;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_TransferCopyWith<ZetherReceivedFrom_Transfer> get copyWith => _$ZetherReceivedFrom_TransferCopyWithImpl<ZetherReceivedFrom_Transfer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Transfer&&(identical(other.entryRef, entryRef) || other.entryRef == entryRef)&&(identical(other.fromUa, fromUa) || other.fromUa == fromUa)&&(identical(other.sendCounter, sendCounter) || other.sendCounter == sendCounter)&&(identical(other.leg, leg) || other.leg == leg)&&(identical(other.taxClass, taxClass) || other.taxClass == taxClass));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryRef,fromUa,sendCounter,leg,taxClass);
}

@override
String toString() {
    return 'ZetherReceivedFrom.transfer(entryRef: $entryRef, fromUa: $fromUa, sendCounter: $sendCounter, leg: $leg, taxClass: $taxClass)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_TransferCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_TransferCopyWith(ZetherReceivedFrom_Transfer value, $Res Function(ZetherReceivedFrom_Transfer) _then) = _$ZetherReceivedFrom_TransferCopyWithImpl;
@useResult
$Res call({
 String entryRef, String fromUa, BigInt sendCounter, int leg, int taxClass
});




}
/// @nodoc
class _$ZetherReceivedFrom_TransferCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_TransferCopyWith<$Res> {
  _$ZetherReceivedFrom_TransferCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Transfer _self;
  final $Res Function(ZetherReceivedFrom_Transfer) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryRef = null,Object? fromUa = null,Object? sendCounter = null,Object? leg = null,Object? taxClass = null,}) {
  return _then(ZetherReceivedFrom_Transfer(
entryRef: null == entryRef ? _self.entryRef : entryRef // ignore: cast_nullable_to_non_nullable
as String,fromUa: null == fromUa ? _self.fromUa : fromUa // ignore: cast_nullable_to_non_nullable
as String,sendCounter: null == sendCounter ? _self.sendCounter : sendCounter // ignore: cast_nullable_to_non_nullable
as BigInt,leg: null == leg ? _self.leg : leg // ignore: cast_nullable_to_non_nullable
as int,taxClass: null == taxClass ? _self.taxClass : taxClass // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Pool extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Pool({required this.nullifier, required this.kind, required this.taxClass}): super._();
  

 final  String nullifier;
 final  int kind;
 final  int taxClass;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_PoolCopyWith<ZetherReceivedFrom_Pool> get copyWith => _$ZetherReceivedFrom_PoolCopyWithImpl<ZetherReceivedFrom_Pool>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Pool&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.kind, kind) || other.kind == kind)&&(identical(other.taxClass, taxClass) || other.taxClass == taxClass));
}


@override
int get hashCode {
    return Object.hash(runtimeType,nullifier,kind,taxClass);
}

@override
String toString() {
    return 'ZetherReceivedFrom.pool(nullifier: $nullifier, kind: $kind, taxClass: $taxClass)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_PoolCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_PoolCopyWith(ZetherReceivedFrom_Pool value, $Res Function(ZetherReceivedFrom_Pool) _then) = _$ZetherReceivedFrom_PoolCopyWithImpl;
@useResult
$Res call({
 String nullifier, int kind, int taxClass
});




}
/// @nodoc
class _$ZetherReceivedFrom_PoolCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_PoolCopyWith<$Res> {
  _$ZetherReceivedFrom_PoolCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Pool _self;
  final $Res Function(ZetherReceivedFrom_Pool) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? nullifier = null,Object? kind = null,Object? taxClass = null,}) {
  return _then(ZetherReceivedFrom_Pool(
nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,kind: null == kind ? _self.kind : kind // ignore: cast_nullable_to_non_nullable
as int,taxClass: null == taxClass ? _self.taxClass : taxClass // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Ragequit extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Ragequit({required this.nullifier, required this.depositIndex, required this.label}): super._();
  

 final  String nullifier;
 final  int depositIndex;
 final  String label;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_RagequitCopyWith<ZetherReceivedFrom_Ragequit> get copyWith => _$ZetherReceivedFrom_RagequitCopyWithImpl<ZetherReceivedFrom_Ragequit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Ragequit&&(identical(other.nullifier, nullifier) || other.nullifier == nullifier)&&(identical(other.depositIndex, depositIndex) || other.depositIndex == depositIndex)&&(identical(other.label, label) || other.label == label));
}


@override
int get hashCode {
    return Object.hash(runtimeType,nullifier,depositIndex,label);
}

@override
String toString() {
    return 'ZetherReceivedFrom.ragequit(nullifier: $nullifier, depositIndex: $depositIndex, label: $label)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_RagequitCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_RagequitCopyWith(ZetherReceivedFrom_Ragequit value, $Res Function(ZetherReceivedFrom_Ragequit) _then) = _$ZetherReceivedFrom_RagequitCopyWithImpl;
@useResult
$Res call({
 String nullifier, int depositIndex, String label
});




}
/// @nodoc
class _$ZetherReceivedFrom_RagequitCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_RagequitCopyWith<$Res> {
  _$ZetherReceivedFrom_RagequitCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Ragequit _self;
  final $Res Function(ZetherReceivedFrom_Ragequit) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? nullifier = null,Object? depositIndex = null,Object? label = null,}) {
  return _then(ZetherReceivedFrom_Ragequit(
nullifier: null == nullifier ? _self.nullifier : nullifier // ignore: cast_nullable_to_non_nullable
as String,depositIndex: null == depositIndex ? _self.depositIndex : depositIndex // ignore: cast_nullable_to_non_nullable
as int,label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Unresolved extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Unresolved({required this.word, required this.both}): super._();
  

 final  String word;
 final  bool both;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherReceivedFrom_UnresolvedCopyWith<ZetherReceivedFrom_Unresolved> get copyWith => _$ZetherReceivedFrom_UnresolvedCopyWithImpl<ZetherReceivedFrom_Unresolved>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Unresolved&&(identical(other.word, word) || other.word == word)&&(identical(other.both, both) || other.both == both));
}


@override
int get hashCode {
    return Object.hash(runtimeType,word,both);
}

@override
String toString() {
    return 'ZetherReceivedFrom.unresolved(word: $word, both: $both)';
}


}

/// @nodoc
abstract mixin class $ZetherReceivedFrom_UnresolvedCopyWith<$Res> implements $ZetherReceivedFromCopyWith<$Res> {
  factory $ZetherReceivedFrom_UnresolvedCopyWith(ZetherReceivedFrom_Unresolved value, $Res Function(ZetherReceivedFrom_Unresolved) _then) = _$ZetherReceivedFrom_UnresolvedCopyWithImpl;
@useResult
$Res call({
 String word, bool both
});




}
/// @nodoc
class _$ZetherReceivedFrom_UnresolvedCopyWithImpl<$Res>
    implements $ZetherReceivedFrom_UnresolvedCopyWith<$Res> {
  _$ZetherReceivedFrom_UnresolvedCopyWithImpl(this._self, this._then);

  final ZetherReceivedFrom_Unresolved _self;
  final $Res Function(ZetherReceivedFrom_Unresolved) _then;

/// Create a copy of ZetherReceivedFrom
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? word = null,Object? both = null,}) {
  return _then(ZetherReceivedFrom_Unresolved(
word: null == word ? _self.word : word // ignore: cast_nullable_to_non_nullable
as String,both: null == both ? _self.both : both // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class ZetherReceivedFrom_Unopened extends ZetherReceivedFrom {
  const ZetherReceivedFrom_Unopened(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherReceivedFrom_Unopened);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherReceivedFrom.unopened()';
}


}




/// @nodoc
mixin _$ZetherTaxPay {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherTaxPay()';
}


}

/// @nodoc
class $ZetherTaxPayCopyWith<$Res>  {
$ZetherTaxPayCopyWith(ZetherTaxPay _, $Res Function(ZetherTaxPay) __);
}


/// Adds pattern-matching-related methods to [ZetherTaxPay].
extension ZetherTaxPayPatterns on ZetherTaxPay {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherTaxPay_Amounts value)?  amounts,TResult Function( ZetherTaxPay_Invoice value)?  invoice,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherTaxPay_Amounts value)  amounts,required TResult Function( ZetherTaxPay_Invoice value)  invoice,}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts():
return amounts(_that);case ZetherTaxPay_Invoice():
return invoice(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherTaxPay_Amounts value)?  amounts,TResult? Function( ZetherTaxPay_Invoice value)?  invoice,}){
final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String payee,  String net,  String tax,  int class_)  amounts,required TResult Function( IssuedInvoice invoice,  InvoiceChoice choice)  invoice,}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts():
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice():
return invoice(_that.invoice,_that.choice);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String payee,  String net,  String tax,  int class_)?  amounts,TResult? Function( IssuedInvoice invoice,  InvoiceChoice choice)?  invoice,}) {final _that = this;
switch (_that) {
case ZetherTaxPay_Amounts() when amounts != null:
return amounts(_that.payee,_that.net,_that.tax,_that.class_);case ZetherTaxPay_Invoice() when invoice != null:
return invoice(_that.invoice,_that.choice);case _:
  return null;

}
}

}

/// @nodoc


class ZetherTaxPay_Amounts extends ZetherTaxPay {
  const ZetherTaxPay_Amounts({required this.payee, required this.net, required this.tax, required this.class_}): super._();
  

 final  String payee;
 final  String net;
 final  String tax;
 final  int class_;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherTaxPay_AmountsCopyWith<ZetherTaxPay_Amounts> get copyWith => _$ZetherTaxPay_AmountsCopyWithImpl<ZetherTaxPay_Amounts>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay_Amounts&&(identical(other.payee, payee) || other.payee == payee)&&(identical(other.net, net) || other.net == net)&&(identical(other.tax, tax) || other.tax == tax)&&(identical(other.class_, class_) || other.class_ == class_));
}


@override
int get hashCode {
    return Object.hash(runtimeType,payee,net,tax,class_);
}

@override
String toString() {
    return 'ZetherTaxPay.amounts(payee: $payee, net: $net, tax: $tax, class_: $class_)';
}


}

/// @nodoc
abstract mixin class $ZetherTaxPay_AmountsCopyWith<$Res> implements $ZetherTaxPayCopyWith<$Res> {
  factory $ZetherTaxPay_AmountsCopyWith(ZetherTaxPay_Amounts value, $Res Function(ZetherTaxPay_Amounts) _then) = _$ZetherTaxPay_AmountsCopyWithImpl;
@useResult
$Res call({
 String payee, String net, String tax, int class_
});




}
/// @nodoc
class _$ZetherTaxPay_AmountsCopyWithImpl<$Res>
    implements $ZetherTaxPay_AmountsCopyWith<$Res> {
  _$ZetherTaxPay_AmountsCopyWithImpl(this._self, this._then);

  final ZetherTaxPay_Amounts _self;
  final $Res Function(ZetherTaxPay_Amounts) _then;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? payee = null,Object? net = null,Object? tax = null,Object? class_ = null,}) {
  return _then(ZetherTaxPay_Amounts(
payee: null == payee ? _self.payee : payee // ignore: cast_nullable_to_non_nullable
as String,net: null == net ? _self.net : net // ignore: cast_nullable_to_non_nullable
as String,tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as String,class_: null == class_ ? _self.class_ : class_ // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class ZetherTaxPay_Invoice extends ZetherTaxPay {
  const ZetherTaxPay_Invoice({required this.invoice, required this.choice}): super._();
  

 final  IssuedInvoice invoice;
 final  InvoiceChoice choice;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherTaxPay_InvoiceCopyWith<ZetherTaxPay_Invoice> get copyWith => _$ZetherTaxPay_InvoiceCopyWithImpl<ZetherTaxPay_Invoice>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherTaxPay_Invoice&&(identical(other.invoice, invoice) || other.invoice == invoice)&&(identical(other.choice, choice) || other.choice == choice));
}


@override
int get hashCode {
    return Object.hash(runtimeType,invoice,choice);
}

@override
String toString() {
    return 'ZetherTaxPay.invoice(invoice: $invoice, choice: $choice)';
}


}

/// @nodoc
abstract mixin class $ZetherTaxPay_InvoiceCopyWith<$Res> implements $ZetherTaxPayCopyWith<$Res> {
  factory $ZetherTaxPay_InvoiceCopyWith(ZetherTaxPay_Invoice value, $Res Function(ZetherTaxPay_Invoice) _then) = _$ZetherTaxPay_InvoiceCopyWithImpl;
@useResult
$Res call({
 IssuedInvoice invoice, InvoiceChoice choice
});




}
/// @nodoc
class _$ZetherTaxPay_InvoiceCopyWithImpl<$Res>
    implements $ZetherTaxPay_InvoiceCopyWith<$Res> {
  _$ZetherTaxPay_InvoiceCopyWithImpl(this._self, this._then);

  final ZetherTaxPay_Invoice _self;
  final $Res Function(ZetherTaxPay_Invoice) _then;

/// Create a copy of ZetherTaxPay
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? invoice = null,Object? choice = null,}) {
  return _then(ZetherTaxPay_Invoice(
invoice: null == invoice ? _self.invoice : invoice // ignore: cast_nullable_to_non_nullable
as IssuedInvoice,choice: null == choice ? _self.choice : choice // ignore: cast_nullable_to_non_nullable
as InvoiceChoice,
  ));
}


}

// dart format on
