// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'pool_custody.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ZetherAnonCustodyRecord {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonCustodyRecord);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonCustodyRecord()';
}


}

/// @nodoc
class $ZetherAnonCustodyRecordCopyWith<$Res>  {
$ZetherAnonCustodyRecordCopyWith(ZetherAnonCustodyRecord _, $Res Function(ZetherAnonCustodyRecord) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonCustodyRecord].
extension ZetherAnonCustodyRecordPatterns on ZetherAnonCustodyRecord {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonCustodyRecord_Deposit value)?  deposit,TResult Function( ZetherAnonCustodyRecord_KemVersion value)?  kemVersion,TResult Function( ZetherAnonCustodyRecord_Request value)?  request,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit() when deposit != null:
return deposit(_that);case ZetherAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that);case ZetherAnonCustodyRecord_Request() when request != null:
return request(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonCustodyRecord_Deposit value)  deposit,required TResult Function( ZetherAnonCustodyRecord_KemVersion value)  kemVersion,required TResult Function( ZetherAnonCustodyRecord_Request value)  request,}){
final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit():
return deposit(_that);case ZetherAnonCustodyRecord_KemVersion():
return kemVersion(_that);case ZetherAnonCustodyRecord_Request():
return request(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonCustodyRecord_Deposit value)?  deposit,TResult? Function( ZetherAnonCustodyRecord_KemVersion value)?  kemVersion,TResult? Function( ZetherAnonCustodyRecord_Request value)?  request,}){
final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit() when deposit != null:
return deposit(_that);case ZetherAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that);case ZetherAnonCustodyRecord_Request() when request != null:
return request(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( ZetherAnonCustodyDeposit deposit)?  deposit,TResult Function( BigInt version,  String kemPk,  String kemPkHash)?  kemVersion,TResult Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)?  request,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit() when deposit != null:
return deposit(_that.deposit);case ZetherAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case ZetherAnonCustodyRecord_Request() when request != null:
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( ZetherAnonCustodyDeposit deposit)  deposit,required TResult Function( BigInt version,  String kemPk,  String kemPkHash)  kemVersion,required TResult Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)  request,}) {final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit():
return deposit(_that.deposit);case ZetherAnonCustodyRecord_KemVersion():
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case ZetherAnonCustodyRecord_Request():
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( ZetherAnonCustodyDeposit deposit)?  deposit,TResult? Function( BigInt version,  String kemPk,  String kemPkHash)?  kemVersion,TResult? Function( int seq,  BigInt kemVersion,  String kemPkHash,  int k,  String aK)?  request,}) {final _that = this;
switch (_that) {
case ZetherAnonCustodyRecord_Deposit() when deposit != null:
return deposit(_that.deposit);case ZetherAnonCustodyRecord_KemVersion() when kemVersion != null:
return kemVersion(_that.version,_that.kemPk,_that.kemPkHash);case ZetherAnonCustodyRecord_Request() when request != null:
return request(_that.seq,_that.kemVersion,_that.kemPkHash,_that.k,_that.aK);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonCustodyRecord_Deposit extends ZetherAnonCustodyRecord {
  const ZetherAnonCustodyRecord_Deposit({required this.deposit}): super._();
  

 final  ZetherAnonCustodyDeposit deposit;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonCustodyRecord_DepositCopyWith<ZetherAnonCustodyRecord_Deposit> get copyWith => _$ZetherAnonCustodyRecord_DepositCopyWithImpl<ZetherAnonCustodyRecord_Deposit>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonCustodyRecord_Deposit&&(identical(other.deposit, deposit) || other.deposit == deposit));
}


@override
int get hashCode {
    return Object.hash(runtimeType,deposit);
}

@override
String toString() {
    return 'ZetherAnonCustodyRecord.deposit(deposit: $deposit)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonCustodyRecord_DepositCopyWith<$Res> implements $ZetherAnonCustodyRecordCopyWith<$Res> {
  factory $ZetherAnonCustodyRecord_DepositCopyWith(ZetherAnonCustodyRecord_Deposit value, $Res Function(ZetherAnonCustodyRecord_Deposit) _then) = _$ZetherAnonCustodyRecord_DepositCopyWithImpl;
@useResult
$Res call({
 ZetherAnonCustodyDeposit deposit
});




}
/// @nodoc
class _$ZetherAnonCustodyRecord_DepositCopyWithImpl<$Res>
    implements $ZetherAnonCustodyRecord_DepositCopyWith<$Res> {
  _$ZetherAnonCustodyRecord_DepositCopyWithImpl(this._self, this._then);

  final ZetherAnonCustodyRecord_Deposit _self;
  final $Res Function(ZetherAnonCustodyRecord_Deposit) _then;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? deposit = null,}) {
  return _then(ZetherAnonCustodyRecord_Deposit(
deposit: null == deposit ? _self.deposit : deposit // ignore: cast_nullable_to_non_nullable
as ZetherAnonCustodyDeposit,
  ));
}


}

/// @nodoc


class ZetherAnonCustodyRecord_KemVersion extends ZetherAnonCustodyRecord {
  const ZetherAnonCustodyRecord_KemVersion({required this.version, required this.kemPk, required this.kemPkHash}): super._();
  

 final  BigInt version;
 final  String kemPk;
 final  String kemPkHash;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonCustodyRecord_KemVersionCopyWith<ZetherAnonCustodyRecord_KemVersion> get copyWith => _$ZetherAnonCustodyRecord_KemVersionCopyWithImpl<ZetherAnonCustodyRecord_KemVersion>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonCustodyRecord_KemVersion&&(identical(other.version, version) || other.version == version)&&(identical(other.kemPk, kemPk) || other.kemPk == kemPk)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash));
}


@override
int get hashCode {
    return Object.hash(runtimeType,version,kemPk,kemPkHash);
}

@override
String toString() {
    return 'ZetherAnonCustodyRecord.kemVersion(version: $version, kemPk: $kemPk, kemPkHash: $kemPkHash)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonCustodyRecord_KemVersionCopyWith<$Res> implements $ZetherAnonCustodyRecordCopyWith<$Res> {
  factory $ZetherAnonCustodyRecord_KemVersionCopyWith(ZetherAnonCustodyRecord_KemVersion value, $Res Function(ZetherAnonCustodyRecord_KemVersion) _then) = _$ZetherAnonCustodyRecord_KemVersionCopyWithImpl;
@useResult
$Res call({
 BigInt version, String kemPk, String kemPkHash
});




}
/// @nodoc
class _$ZetherAnonCustodyRecord_KemVersionCopyWithImpl<$Res>
    implements $ZetherAnonCustodyRecord_KemVersionCopyWith<$Res> {
  _$ZetherAnonCustodyRecord_KemVersionCopyWithImpl(this._self, this._then);

  final ZetherAnonCustodyRecord_KemVersion _self;
  final $Res Function(ZetherAnonCustodyRecord_KemVersion) _then;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? version = null,Object? kemPk = null,Object? kemPkHash = null,}) {
  return _then(ZetherAnonCustodyRecord_KemVersion(
version: null == version ? _self.version : version // ignore: cast_nullable_to_non_nullable
as BigInt,kemPk: null == kemPk ? _self.kemPk : kemPk // ignore: cast_nullable_to_non_nullable
as String,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAnonCustodyRecord_Request extends ZetherAnonCustodyRecord {
  const ZetherAnonCustodyRecord_Request({required this.seq, required this.kemVersion, required this.kemPkHash, required this.k, required this.aK}): super._();
  

 final  int seq;
 final  BigInt kemVersion;
/// the record's own word: the key's hash, or zero
 final  String kemPkHash;
 final  int k;
 final  String aK;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonCustodyRecord_RequestCopyWith<ZetherAnonCustodyRecord_Request> get copyWith => _$ZetherAnonCustodyRecord_RequestCopyWithImpl<ZetherAnonCustodyRecord_Request>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonCustodyRecord_Request&&(identical(other.seq, seq) || other.seq == seq)&&(identical(other.kemVersion, kemVersion) || other.kemVersion == kemVersion)&&(identical(other.kemPkHash, kemPkHash) || other.kemPkHash == kemPkHash)&&(identical(other.k, k) || other.k == k)&&(identical(other.aK, aK) || other.aK == aK));
}


@override
int get hashCode {
    return Object.hash(runtimeType,seq,kemVersion,kemPkHash,k,aK);
}

@override
String toString() {
    return 'ZetherAnonCustodyRecord.request(seq: $seq, kemVersion: $kemVersion, kemPkHash: $kemPkHash, k: $k, aK: $aK)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonCustodyRecord_RequestCopyWith<$Res> implements $ZetherAnonCustodyRecordCopyWith<$Res> {
  factory $ZetherAnonCustodyRecord_RequestCopyWith(ZetherAnonCustodyRecord_Request value, $Res Function(ZetherAnonCustodyRecord_Request) _then) = _$ZetherAnonCustodyRecord_RequestCopyWithImpl;
@useResult
$Res call({
 int seq, BigInt kemVersion, String kemPkHash, int k, String aK
});




}
/// @nodoc
class _$ZetherAnonCustodyRecord_RequestCopyWithImpl<$Res>
    implements $ZetherAnonCustodyRecord_RequestCopyWith<$Res> {
  _$ZetherAnonCustodyRecord_RequestCopyWithImpl(this._self, this._then);

  final ZetherAnonCustodyRecord_Request _self;
  final $Res Function(ZetherAnonCustodyRecord_Request) _then;

/// Create a copy of ZetherAnonCustodyRecord
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? seq = null,Object? kemVersion = null,Object? kemPkHash = null,Object? k = null,Object? aK = null,}) {
  return _then(ZetherAnonCustodyRecord_Request(
seq: null == seq ? _self.seq : seq // ignore: cast_nullable_to_non_nullable
as int,kemVersion: null == kemVersion ? _self.kemVersion : kemVersion // ignore: cast_nullable_to_non_nullable
as BigInt,kemPkHash: null == kemPkHash ? _self.kemPkHash : kemPkHash // ignore: cast_nullable_to_non_nullable
as String,k: null == k ? _self.k : k // ignore: cast_nullable_to_non_nullable
as int,aK: null == aK ? _self.aK : aK // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

// dart format on
