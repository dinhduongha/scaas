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
